// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/google/uuid"
)

// RevocationLoss identifies a missing usable recording permission. Publication
// is validated separately. It contains no leaf, account, principal or secret.
type RevocationLoss struct {
	Scope  decision.Scope `json:"scope"`
	Reason string         `json:"reason"`
}

// RevocationCoverageError prevents a policy transition. Losses is bounded by
// the policy dimension; reaching that bound fails the scan without truncation.
type RevocationCoverageError struct{ Losses []RevocationLoss }

func (e *RevocationCoverageError) Error() string {
	return fmt.Sprintf("registry: %d revocation coverage losses", len(e.Losses))
}
func (e *RevocationCoverageError) Unwrap() error { return ErrConflict }

type coverageGrant struct {
	Policy      decision.Policy
	Self, Token bool
}

type coveragePolicies struct {
	Certificates []decision.Policy
	Revocation   []coverageGrant
}

// Read the exact immutable policy once, without joining its pages into a
// second, contiguous copy under the activation transaction.
func decodeCoverage(p Proposal, input io.Reader) (coveragePolicies, error) {
	var policies coveragePolicies
	h := sha256.New()
	h.Write([]byte(policyDomain))
	r := bufio.NewReader(io.TeeReader(input, h))
	first, err := r.Peek(1)
	if err != nil || first[0] != '{' || jsonv2.UnmarshalRead(r, &policies, json.DefaultOptionsV1()) != nil || Digest(h.Sum(nil)) != p.Policy ||
		len(policies.Certificates) > MaxPlanBindings || len(policies.Revocation) > MaxPlanBindings {
		return policies, ErrConflict
	}
	return policies, nil
}

// CheckRevocationCoverage inspects a candidate against current durable
// obligations. The activation guard repeats this check under its revision
// fence and transaction; this read alone never authorizes a transition.
func (s *Store) CheckRevocationCoverage(ctx context.Context, candidate Digest, raw []byte) error {
	if ctx == nil || s == nil || len(raw) == 0 {
		return ErrInvalid
	}
	return s.run(false, func(tx transaction) error {
		p, err := s.proposal(tx, candidate)
		if err != nil {
			return err
		}
		return s.revocationCoverage(ctx, tx, p, raw, s.now().UTC())
	})
}

// A matching permission is usable only through a proof the protocol actually
// supports. KEM and composite ACME subjects have no certificate-key JWS path;
// their authenticated account permission is independent of the issuer key.
func usableRevocation(g coverageGrant, scope decision.Scope, protocol Protocol, state decision.IssuerState, now time.Time) bool {
	if g.Policy.Scope != scope {
		return false
	}
	self := g.Self && scope.Subject.Algorithm.ValidSigner()
	if protocol == RA || protocol == ACME && (capability.IsSLH(scope.Subject.Algorithm.Name) || capability.IsComposite(scope.Subject.Algorithm.Name)) {
		self = false
	}
	if !g.Token && !self {
		return false
	}
	facts := decision.Request{Scope: scope, Intent: decision.Revoke, Proof: decision.AuthorizedRevocation,
		Authorized: true, State: state, Now: now}
	return decision.Evaluate(facts, g.Policy).Allowed()
}

// Construct eligible facts only to ask whether any certificate operation is
// allowed by this policy. No signing or authorization capability is produced.
func policyNeedsRevocation(p decision.Policy, state decision.IssuerState, now time.Time) bool {
	for _, op := range []decision.Operation{decision.Issue, decision.Renew, decision.Rekey} {
		r := decision.Request{Scope: p.Scope, Intent: op, Authorized: true, State: state, Now: now,
			SigningReady: true, LeafReady: true, SignerKey: decision.Clear, Key: decision.Clear, Proof: decision.SignedRequest}
		if p.Scope.Protocol == decision.ACME {
			r.Intent, r.Account, r.Proof = "", "coverage", decision.OrderAndCSR
			if !p.Scope.Subject.Algorithm.ValidSigner() {
				r.Proof = decision.OrderAndKEM
			}
		}
		if op != decision.Issue {
			r.Previous = &decision.Predecessor{Link: decision.NativeLink, Provisioner: p.Scope.Provisioner,
				Generation: p.Scope.Generation, Subject: p.Scope.Subject, Relation: decision.SameKey,
				Key: decision.Clear, Status: decision.Current, NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Second)}
			if p.Scope.Protocol == decision.ACME {
				r.Previous.Link, r.Previous.Account = decision.Exact, r.Account
			} else {
				r.Proof = decision.Holder
			}
			if op == decision.Rekey {
				r.Previous.Relation = decision.NewKey
				if p.Scope.Protocol == decision.Native {
					r.Proof = decision.HolderAndNewKey
				}
			}
		}
		if decision.Evaluate(r, p).Allowed() {
			return true
		}
	}
	return false
}

func (s *Store) revocationCoverage(ctx context.Context, tx transaction, p Proposal, raw []byte, now time.Time) error {
	return s.coverageFromReader(ctx, tx, p, bytes.NewReader(raw), now)
}

func (s *Store) coverageFromReader(ctx context.Context, tx transaction, p Proposal, input io.Reader, now time.Time) error {
	policies, err := decodeCoverage(p, input)
	if err != nil {
		return err
	}
	var losses []RevocationLoss
	seen := make(map[decision.Scope]bool)
	need := func(scope decision.Scope, protocol Protocol, reason string) error {
		issuer := p.issuer(scope.Generation)
		if present(issuer.CRLScope) && issuer.State != decision.Retired {
			for _, grant := range policies.Revocation {
				if usableRevocation(grant, scope, protocol, issuer.State, now) {
					return nil
				}
			}
		}
		if !seen[scope] {
			if len(losses) == MaxPlanBindings {
				return ErrInventoryLimit
			}
			seen[scope] = true
			losses = append(losses, RevocationLoss{Scope: scope, Reason: reason})
		}
		return nil
	}
	for _, row := range policies.Certificates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if policyNeedsRevocation(row, p.issuer(row.Scope.Generation).State, now) {
			protocol := Native
			if row.Scope.Protocol == decision.ACME {
				protocol = ACME
			} else {
				// RA uses a native policy scope but can revoke only through
				// its authenticated mandate, never a certificate-holder proof.
				for _, binding := range p.Spec.Bindings {
					if binding.Protocol == RA && binding.Fixed == row.Scope.Generation &&
						binding.Provisioner == row.Scope.Provisioner && binding.EffectivePopulation() == row.Scope.Population {
						protocol = RA
					}
				}
			}
			if err := need(row.Scope, protocol, "newly-issuable-subject"); err != nil {
				return err
			}
		}
	}
	idx := s.config.index
	err = tx.walk(func(k, _ []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !bytes.HasPrefix(k, idx("reservation")) {
			return nil
		}
		parts, err := decode(k, 4)
		if err != nil || len(parts[3]) != 16 {
			return ErrStore
		}
		v, err := s.reservation(tx, uuid.UUID(parts[3]))
		if err != nil {
			return err
		}
		if _, err := s.crlDecision(tx, v.ID); err == nil {
			return nil
		} else if err != ErrMissing {
			return err
		}
		profile, open, err := s.obligationProfile(tx, v, now)
		if err != nil {
			return err
		}
		if !open {
			return nil
		}
		r := v.Request
		protocol := decision.Native
		if r.Protocol == ACME {
			protocol = decision.ACME
		}
		// The generation's signer identity is immutable; current issuance
		// bindings must not decide who can revoke an earlier certificate.
		scope := decision.Scope{Generation: r.Path.Generation, Protocol: protocol,
			Population: r.Assignment.EffectivePopulation(), Subject: profile, Signer: p.issuer(r.Path.Generation).Profile}
		for _, grant := range policies.Revocation {
			g := grant.Policy.Scope
			if g.Generation == scope.Generation && g.Protocol == scope.Protocol && g.Population == scope.Population &&
				g.Subject == scope.Subject && sha256.Sum256([]byte(g.Provisioner)) == r.Provisioner {
				scope.Provisioner = g.Provisioner
				if usableRevocation(grant, scope, r.Protocol, p.issuer(scope.Generation).State, now) &&
					present(p.issuer(scope.Generation).CRLScope) && p.issuer(scope.Generation).State != decision.Retired {
					return nil
				}
			}
		}
		if scope.Provisioner == "" {
			// Recover its public configured name without trusting current routing.
			for _, binding := range p.Spec.Bindings {
				if sha256.Sum256([]byte(binding.Provisioner)) == r.Provisioner {
					scope.Provisioner = binding.Provisioner
				}
			}
		}
		return need(scope, r.Protocol, "open-historical-obligation")
	})
	if err != nil {
		return err
	}
	if len(losses) != 0 {
		return &RevocationCoverageError{Losses: losses}
	}
	return nil
}

func (s *Store) obligationProfile(tx transaction, v Reservation, now time.Time) (decision.Profile, bool, error) {
	result, err := s.result(tx, v.ID)
	if err == nil {
		leaf, err := x509.ParseCertificate(result.Leaf)
		if err != nil || sha256.Sum256(leaf.RawTBSCertificate) != v.Request.TBSHash {
			return decision.Profile{}, false, ErrStore
		}
		if now.After(leaf.NotAfter) {
			return decision.Profile{}, false, nil
		}
		profile, err := certificateProfile(leaf)
		return profile, true, err
	}
	if err != ErrMissing {
		return decision.Profile{}, false, err
	}
	effect, err := s.effect(tx, v)
	if err != nil {
		return decision.Profile{}, false, err
	}
	if effect.State == EffectRejected {
		return decision.Profile{}, false, nil
	}
	if effect.Plan.Subject.Algorithm.Name != "" {
		return effect.Plan.Subject, true, nil
	}
	// A reservation without an effect still retains its original policy hash.
	// Resolve the exact subject scope from that immutable document, not a new
	// algorithm default or the CSR's algorithm alone.
	assignment := v.Request.Assignment
	if !assignment.Valid() {
		return decision.Profile{}, false, ErrStore
	}
	raw, _, err := openObject(tx, s.config.index("policy-document", assignment.Policy[:]))
	if err != nil {
		return decision.Profile{}, false, err
	}
	initial, err := s.proposal(tx, assignment.Revision.Candidate)
	if err != nil {
		return decision.Profile{}, false, err
	}
	policies, err := decodeCoverage(initial, raw)
	if err != nil {
		return decision.Profile{}, false, err
	}
	domain := "profile"
	if v.Request.Protocol == ACME {
		domain = "acme-profile"
	}
	for _, policy := range policies.Certificates {
		encoded, err := json.Marshal([]any{policy.Scope})
		if err != nil {
			return decision.Profile{}, false, err
		}
		hash := sha256.Sum256(append([]byte("bigfoot/native/"+domain+"\x00"), encoded...))
		if hash == v.Request.Profile {
			return policy.Scope.Subject, true, nil
		}
	}
	return decision.Profile{}, false, ErrStore
}
