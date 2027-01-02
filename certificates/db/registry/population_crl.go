// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// RecheckPublication rechecks algorithm policy on the actual signer after
// waiting for the provider lock. It does not reserve a number or authorize
// publication by itself. The original guard owns the reservation.
func (s *Store) RecheckPublication(ctx context.Context, a PublicationAuthorization) error {
	if s == nil || ctx == nil || a.Facts.Intent != decision.PublishCRL || a.Facts.Scope.Generation != a.Reservation.Owner.Generation {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.run(false, func(tx transaction) error {
		return s.evaluatePublication(ctx, tx, a)
	})
}

// A shared list cannot use a per-group exception to authorize a signature
// for another group. Check all represented groups when the applicable rule
// or exemption is group-specific. Ordinary CA-wide rules need no leaf scan.
// Reading existing lists and recording revocations never enter this check.
func (s *Store) evaluatePublication(ctx context.Context, tx transaction, a PublicationAuthorization) error {
	h, err := s.populationHead(tx)
	if err != nil || !present(h.Digest) {
		return err
	}
	c, err := s.catalogAt(tx, h.Digest)
	if err != nil {
		return err
	}
	var applies, scoped bool
	gen := a.Reservation.Owner.Generation
	for _, r := range c.Restrictions {
		if r.State != decision.Unrestricted && slices.Contains(r.Operations, decision.PublishCRL) &&
			(r.Generation == "" || r.Generation == gen.String()) {
			applies = true
			scoped = scoped || r.Group != ""
		}
	}
	if !applies {
		return nil
	}
	for _, e := range c.Exceptions {
		if e.Operation == decision.PublishCRL && e.Group != "" {
			scoped = true
		}
	}
	var groups []uuid.UUID
	if scoped {
		groups, err = s.publicationGroups(ctx, tx, h.Digest, a.Reservation.Scope)
		if err != nil {
			return err
		}
	}
	if len(groups) == 0 {
		// The nil UUID cannot be configured as a group. On an empty list
		// only unscoped restrictions and exemptions can match.
		groups = []uuid.UUID{uuid.Nil}
	}
	chain, err := s.chain(tx, a.Reservation.Owner)
	if err != nil {
		return err
	}
	uses, err := pathUses(chain)
	if err != nil {
		return err
	}
	signer := a.Facts.Scope.Signer
	uses = append(uses, decision.CryptoUse{Role: decision.CRLSignature, Algorithm: signer, Hash: publicationHash(signer)})
	at, err := s.confirmationTime(tx)
	if err != nil {
		return err
	}
	facts := decision.PopulationFacts{Operation: decision.PublishCRL, Generation: gen, Signer: signer, Now: at, Uses: uses}
	for _, id := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		facts.Group = id.String()
		rules := decision.PopulationRules{Restrictions: c.Restrictions}
		for _, e := range c.Exceptions {
			if e.Operation == decision.PublishCRL && (e.Group == "" || e.Group == facts.Group) {
				rules.Exceptions = append(rules.Exceptions, e)
			}
		}
		d := decision.EvaluatePopulation(facts, rules)
		if !d.Allowed() {
			return &PopulationError{Code: d.Reason, Decision: d}
		}
	}
	return ctx.Err()
}

// Follow the existing publication index under the same NoSQL snapshot.
// It includes reservations without certificates. Only the durable signed
// result establishes membership. Each group is evaluated once.
func (s *Store) publicationGroups(ctx context.Context, tx transaction, rev, scope Digest) ([]uuid.UUID, error) {
	idx := s.config.index
	h, err := read[head](tx, idx("head", []byte("publication"), scope[:]))
	if err == ErrMissing {
		return nil, nil
	}
	if err != nil || !validCounter(h.Count) || len(h.Material) != 0 {
		return nil, ErrStore
	}
	seen := make(map[uuid.UUID]bool)
	var groups []uuid.UUID
	for n := uint64(1); n <= h.Count; n++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, err := read[uuid.UUID](tx, idx("entry", []byte("publication"), scope[:], number(n)))
		if err != nil || !validID(id) {
			return nil, ErrStore
		}
		v, err := s.reservation(tx, id)
		if err != nil || v.Request.Publication != scope {
			return nil, ErrStore
		}
		m, err := s.memberAt(tx, id, rev)
		if err == ErrMissing {
			if _, err := s.result(tx, id); err == ErrMissing {
				continue
			}
			return nil, ErrStore
		}
		if err != nil {
			return nil, err
		}
		if !seen[m.Current] {
			groups = append(groups, m.Current)
			seen[m.Current] = true
		}
	}
	return groups, nil
}

// MarshalUnsignedIssuerCRL always selects the issuer's default signature.
// Leave unsupported hash bindings unknown so a matching rule fails closed.
func publicationHash(signer decision.Algorithm) string {
	switch signer.Name {
	case "RSA":
		return "SHA-256"
	case "ECDSA":
		switch signer.Curve {
		case "P-256":
			return "SHA-256"
		case "P-384":
			return "SHA-384"
		case "P-521":
			return "SHA-512"
		}
	case "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return "none"
	}
	return ""
}
