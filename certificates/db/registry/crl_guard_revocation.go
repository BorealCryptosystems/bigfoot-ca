// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// RevocationAuthorization is resolved by a trusted protocol adapter after
// checking the principal's proof on this exact issuance and reason. Neither
// the facts nor the policy may be obtained from a client-supplied grant.
type RevocationAuthorization struct {
	Request RevocationRequest
	Facts   decision.Request
	Policy  decision.Policy
}

// Epoch identifies the immutable lifetime of this open store.
func (s *Store) Epoch() uint64 { return s.config.Epoch }

// Issuance returns an owned copy of the original reservation for an authorized
// local adapter. It does not attest that signing completed.
func (s *Store) Issuance(id uuid.UUID) (Reservation, error) {
	if !validID(id) {
		return Reservation{}, ErrInvalid
	}
	var v Reservation
	err := s.run(false, func(tx transaction) error {
		var err error
		v, err = s.reservation(tx, id)
		return err
	})
	return v, err
}

// IssuerState resolves the activated generation, including an imported
// revocation-only signer. Before the first explicit revision a bootstrap
// generation must hold DN authority. A key reserved for an interrupted CSR
// confers no issuer state. This lookup alone never authorizes signing.
func (s *Store) IssuerState(id uuid.UUID) (decision.IssuerState, error) {
	if !validID(id) {
		return 0, ErrInvalid
	}
	var state decision.IssuerState
	err := s.run(false, func(tx transaction) error {
		rev, p, err := s.active(tx)
		if err != nil {
			return err
		}
		state, err = s.issuerState(tx, id, rev, p)
		return err
	})
	return state, err
}

func (s *Store) issuerState(tx transaction, id uuid.UUID, rev Revision, p Proposal) (decision.IssuerState, error) {
	if present(rev.Candidate) {
		v := p.issuer(id)
		if v.Path.Generation != id {
			return 0, ErrMissing
		}
		return v.State, nil
	}
	gen, err := read[generation](tx, s.config.index("generation", id[:]))
	if err != nil {
		return 0, err
	}
	if len(gen.Key) == 0 || !present(gen.KeyRef) {
		return 0, ErrStore
	}
	if err := s.checkDNAuthority(tx, id); err != nil {
		return 0, err
	}
	if err = s.checkImportedRole(tx, id); err == ErrConflict {
		return decision.RevocationOnly, nil
	} else if err != nil {
		return 0, err
	}
	return decision.Active, nil
}

// IssuedProfile revalidates the exact leaf, serial, TBS and archived signing
// path at a common validity instant, independently of present-day expiry.
func (s *Store) IssuedProfile(id uuid.UUID) (decision.Profile, error) {
	profile, _, err := s.IssuedProfiles(id)
	return profile, err
}

// IssuedProfiles verifies the archived leaf and returns both subject and
// issuer profiles. The caller can authenticate the old scope independently
// from the generation chosen for a renewal or rekey.
func (s *Store) IssuedProfiles(id uuid.UUID) (decision.Profile, decision.Algorithm, error) {
	v, err := s.Issuance(id)
	if err != nil {
		return decision.Profile{}, decision.Algorithm{}, err
	}
	profile, signer, _, err := s.issuedIdentity(v)
	return profile, signer, err
}

func (s *Store) issuedIdentity(v Reservation) (decision.Profile, decision.Algorithm, Digest, error) {
	var empty decision.Profile
	var unknown decision.Algorithm
	result, err := s.Receipt(v.ID)
	if err != nil {
		return empty, unknown, Digest{}, err
	}
	chain, err := s.LoadPath(v.Request.Path)
	if err != nil {
		return empty, unknown, Digest{}, err
	}
	leaf, err := x509.ParseCertificate(result.Leaf)
	if err != nil {
		return empty, unknown, Digest{}, ErrStore
	}
	at := leaf.NotBefore
	var issuer *x509.Certificate
	for _, der := range chain.DER {
		issuer, err = x509.ParseCertificate(der)
		if err != nil {
			return empty, unknown, Digest{}, ErrStore
		}
		if issuer.NotBefore.After(at) {
			at = issuer.NotBefore
		}
	}
	if issuer == nil || verifyResult(v.Request, chain, result.Leaf, at) != nil {
		return empty, unknown, Digest{}, ErrStore
	}
	signer, err := subjectAlgorithm(issuer.RawSubjectPublicKeyInfo)
	if err != nil {
		return empty, unknown, Digest{}, ErrStore
	}
	profile, err := certificateProfile(leaf)
	if err != nil {
		return empty, unknown, Digest{}, ErrStore
	}
	return profile, signer, result.Fingerprint, nil
}

func (g *Guard) registered(s *Store) bool {
	return g != nil && s != nil && s.effects.Load() == g
}

// Revoke atomically records a decision, pending publication and, for reason
// one, the compromise. Neither a live signer nor a current CRL is required.
func (g *Guard) Revoke(ctx context.Context, s *Store, a RevocationAuthorization) (CRLDecision, error) {
	r := a.Request
	if ctx == nil || !g.registered(s) || !r.valid() || r.Authority != s.AuthorityID() || r.Epoch != s.Epoch() || a.Facts.Intent != decision.Revoke || a.Facts.Previous != nil {
		return CRLDecision{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return CRLDecision{}, err
	}
	v, err := s.Issuance(r.Issuance)
	if err != nil {
		return CRLDecision{}, err
	}
	req := v.Request
	scope := a.Facts.Scope
	if len(scope.Provisioner) > MaxProvisionerBytes || len(scope.Population) > MaxProvisionerBytes || len(a.Facts.Account) > MaxProvisionerBytes ||
		scope.Generation != req.Path.Generation || (req.Assignment.Valid() && scope.Population != req.Assignment.EffectivePopulation()) || sha256.Sum256([]byte(scope.Provisioner)) != req.Provisioner {
		return CRLDecision{}, ErrConflict
	}
	switch req.Protocol {
	case Native, RA:
		if scope.Protocol != decision.Native {
			return CRLDecision{}, ErrConflict
		}
	case ACME:
		if scope.Protocol != decision.ACME || a.Facts.Account != "" && sha256.Sum256([]byte(a.Facts.Account)) != req.Account {
			return CRLDecision{}, ErrConflict
		}
	default:
		return CRLDecision{}, ErrInvalid
	}
	profile, signer, fingerprint, err := s.issuedIdentity(v)
	if err != nil {
		return CRLDecision{}, err
	}
	if profile != scope.Subject || signer != scope.Signer {
		return CRLDecision{}, ErrConflict
	}
	a.Facts.Now = s.now().UTC()
	if !decision.Evaluate(a.Facts, a.Policy).Allowed() || r.At.After(a.Facts.Now) {
		return CRLDecision{}, ErrConflict
	}
	var d CRLDecision
	err = s.withRevocation(ctx, r, req.Publication, func() error {
		return s.run(true, func(tx transaction) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := g.checkDomains(s, tx); err != nil {
				return err
			}
			head, active, err := s.active(tx)
			if err != nil {
				return err
			}
			state, err := s.issuerState(tx, req.Path.Generation, head, active)
			if err != nil {
				return err
			}
			if head.Number != r.Revision || state != a.Facts.State {
				return ErrConflict
			}
			a.Facts.Now, err = s.referenceTime(a.Facts.Now)
			if err != nil {
				return err
			}
			if !decision.Evaluate(a.Facts, a.Policy).Allowed() {
				return ErrConflict
			}
			current, err := s.reservation(tx, v.ID)
			if err != nil || publicHash(current) != publicHash(v) {
				return ErrStore
			}
			receipt, err := s.result(tx, v.ID)
			if err != nil || receipt.Fingerprint != fingerprint {
				return ErrStore
			}
			if err = s.recordDecision(tx, r, current, fingerprint); err != nil {
				return err
			}
			d, err = s.crlDecision(tx, v.ID)
			return err
		})
	})
	if err != nil {
		return CRLDecision{}, err
	}
	return d, nil
}
