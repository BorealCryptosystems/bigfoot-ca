// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// EvaluateAssignment checks the issuer's existing rights before reserving a
// serial. The final check also binds the effective X.509 validity interval.
func (s *Store) EvaluateAssignment(a Authorization, before, after, now time.Time) (decision.Operation, error) {
	d, _, err := s.populationEvaluation(a, before, after, now)
	return d.Operation, err
}

// CheckPopulation returns the shortest authorized end date of the rendered
// leaf. It has no effect on orders, reservations, membership or usage counts.
func (s *Store) CheckPopulation(a Authorization, before, after, now time.Time) (time.Time, error) {
	d, _, err := s.populationEvaluation(a, before, after, now)
	if err != nil {
		return time.Time{}, err
	}
	return d.NotAfter, nil
}

func (s *Store) populationEvaluation(a Authorization, before, after, now time.Time) (decision.PopulationDecision, decision.PopulationDecision, error) {
	var out, target decision.PopulationDecision
	err := s.run(false, func(tx transaction) error {
		var err error
		out, target, err = s.evaluateGroups(tx, a, before, after, now)
		return err
	})
	return out, target, err
}

func signatureHash(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return "SHA-1"
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		return "SHA-256"
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		return "SHA-384"
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		return "SHA-512"
	case x509.PureEd25519:
		return "none"
	}
	return ""
}

// pathUses walks the externally authenticated path in root-first order.
// A certificate signature belongs to the parent key, not the subject key.
func pathUses(chain Chain) ([]decision.CryptoUse, error) {
	var parent decision.Algorithm
	uses := make([]decision.CryptoUse, 0, len(chain.DER))
	for i, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrStore
		}
		key, err := subjectAlgorithm(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return nil, ErrStore
		}
		if i == 0 {
			uses = append(uses, decision.CryptoUse{Role: decision.TrustAnchor, Algorithm: key})
		} else {
			uses = append(uses, decision.CryptoUse{Role: decision.ChainSignature, Algorithm: parent, Hash: signatureHash(cert.SignatureAlgorithm)})
		}
		parent = key
	}
	return uses, nil
}

func (s *Store) evaluateGroups(tx transaction, a Authorization, before, after, now time.Time) (decision.PopulationDecision, decision.PopulationDecision, error) {
	var empty decision.PopulationDecision
	req := a.Facts
	req.Now = now.UTC()
	r := a.Original
	head, err := s.populationHead(tx)
	if err != nil {
		return empty, empty, err
	}
	if !present(head.Digest) && !validID(r.Assignment.Group) {
		grant := decision.EvaluateBoth(req, a.Initial, a.Current)
		if !grant.Allowed() {
			return empty, empty, ErrConflict
		}
		return decision.PopulationDecision{Operation: grant.Operation, At: now, NotBefore: before, NotAfter: after}, empty, nil
	}
	if r.Assignment.GroupRevision != head.Digest || !validID(r.Assignment.Group) {
		return empty, empty, ErrConflict
	}
	c, err := s.catalogAt(tx, head.Digest)
	if err != nil {
		return empty, empty, err
	}
	group, err := c.group(r.Assignment.Group)
	if err != nil {
		return empty, empty, err
	}
	if group.State == GroupArchived || group.State != GroupActive && r.Operation == Issue {
		return empty, empty, populationDenied("GROUP_DENIED")
	}
	rules := c.rules(group)
	facts := decision.PopulationFacts{
		Group: group.ID.String(), Operation: decision.Operation(r.Operation), Generation: req.Scope.Generation,
		Subject: req.Scope.Subject.Algorithm, Signer: req.Scope.Signer,
		NotBefore: before.UTC().Truncate(time.Second), NotAfter: after.UTC().Truncate(time.Second), Now: req.Now,
	}
	chain, err := s.chain(tx, r.Path)
	if err != nil {
		return empty, empty, err
	}
	facts.Uses, err = pathUses(chain)
	if err != nil {
		return empty, empty, err
	}
	var member CertificateMembership
	if req.Previous != nil {
		member, err = s.memberAt(tx, r.Previous, head.Digest)
		if err != nil {
			return empty, empty, err
		}
		if member.Current != group.ID && (r.Operation != Issue || r.Protocol == ACME) {
			return empty, empty, ErrConflict
		}
		if r.Protocol == ACME && r.Operation == Issue {
			// A change of generation or profile may turn replaces into
			// issuance. Check admission before consuming the order claim.
			binding := IssuerBinding{
				Protocol: ACME, Provisioner: req.Scope.Provisioner, Population: req.Scope.Population,
			}
			if !group.permits(binding, DefaultGroupID(c.Authority)) {
				return empty, empty, populationDenied("GROUP_DENIED")
			}
		}
		facts.PredecessorSHA256 = hex.EncodeToString(member.Fingerprint[:])
		facts.PreviousGeneration = req.Previous.Generation
		if r.Protocol == Native {
			facts.Uses = append(facts.Uses, decision.CryptoUse{Role: decision.HolderProof, Algorithm: req.Previous.Subject.Algorithm,
				Generation: uuid.UUID(req.Previous.Generation).String()})
		}
	}
	var current decision.PopulationDecision
	for _, policy := range []decision.Policy{a.Initial, a.Current} {
		current = decision.EvaluateWithPopulation(req, policy, facts, rules)
		if !current.Allowed() {
			return empty, empty, &PopulationError{Code: current.Reason, Decision: current}
		}
	}
	if r.Operation != Rekey || group.Policy == nil || !group.Policy.ReturnToOriginOnCompliantRekey || member.Origin == group.ID {
		return current, empty, nil
	}
	destination, err := c.group(member.Origin)
	if err != nil || destination.State != GroupActive {
		return empty, empty, populationDenied("RETURN_TARGET_DENIED")
	}
	_, proposal, err := s.active(tx)
	if err != nil {
		return empty, empty, err
	}
	binding, err := proposal.requestBinding(r)
	if err != nil || !destination.permits(binding, DefaultGroupID(c.Authority)) {
		return empty, empty, populationDenied("RETURN_TARGET_DENIED")
	}
	result, target := decision.EvaluateRekeyReturn(facts, rules, c.rules(destination), destination.ID.String())
	if !result.Allowed() || !target.Allowed() {
		return empty, empty, &PopulationError{Code: "RETURN_TARGET_DENIED", Decision: result}
	}
	result.ReviewDue = current.ReviewDue
	return result, target, nil
}

// RecheckPopulation runs inside the signer exclusion, after any wait.
// Never hold a database transaction while invoking a provider.
func (f Footprint) RecheckPopulation(ctx context.Context) error {
	if f.store == nil || f.owner == nil || f.delivery || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.store.run(false, func(tx transaction) error {
		rev, active, err := f.store.active(tx)
		if err != nil {
			return err
		}
		if rev.Number != f.reserved.Request.Revision {
			return ErrConflict
		}
		var dispatched *PopulationDecisions
		if validID(f.reserved.Request.Assignment.Group) {
			e, err := f.store.effect(tx, f.reserved)
			if err != nil {
				return err
			}
			if e.State != EffectUncertain || !e.Dispatched || e.Commitment != publicHash(f.plan) || e.GroupDecisions == nil {
				return ErrConflict
			}
			dispatched = e.GroupDecisions
			f.issuedDecisions = &PopulationDecisions{Revision: f.reserved.Request.Assignment.GroupRevision}
		}
		now, err := f.store.confirmationTime(tx)
		if err != nil {
			return err
		}
		if err := f.permit(tx, active, now); err != nil {
			return err
		}
		if dispatched != nil && !dispatched.stillApplies(f.issuedDecisions) {
			return ErrConflict
		}
		return ctx.Err()
	})
}

// The clock may advance while waiting for a signer. Every other recorded
// fact must still match, including the exact window and any exceptions
// consumed in either group. Never overwrite the original dispatch evidence.
func (d *PopulationDecisions) stillApplies(current *PopulationDecisions) bool {
	if d.Revision != current.Revision || !sameAuthorization(d.Current, current.Current) {
		return false
	}
	if d.Destination == nil || current.Destination == nil {
		return d.Destination == current.Destination
	}
	return sameAuthorization(*d.Destination, *current.Destination)
}

func sameAuthorization(before, after decision.PopulationDecision) bool {
	if after.At.Before(before.At) {
		return false
	}
	after.At = before.At
	return reflect.DeepEqual(before, after)
}
