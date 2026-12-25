// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// KeyImpact is a local, unfiltered reference. A zero fingerprint denotes
// an outstanding reservation with unknown outcome. A match never asserts
// revocation or CRL publication. Authorize and filter before external use.
type KeyImpact struct {
	ID          uuid.UUID
	Generation  uuid.UUID
	Serial      string
	Fingerprint Digest
}

// ImpactCursor belongs to one incident, authority and configuration snapshot.
// Start with the zero value. A zero next cursor means the scan is complete.
// It is not a remote API token. Never accept an unsigned external position.
type ImpactCursor struct {
	authority uuid.UUID
	epoch     uint64
	revision  uint64
	ref       CompromiseRef
	version   uint64
	part      int
	after     uint64
}

// KeyImpacts examines at most limit (1..32) indexed uses per call, including
// duplicates. A page can be empty with more work pending. Re-read a pending
// receipt by its ID, since an earlier commitment may complete after the scan.
func (s *Store) KeyImpacts(ref CompromiseRef, cursor ImpactCursor, limit int) ([]KeyImpact, ImpactCursor, error) {
	if limit < 1 || limit > 32 {
		return nil, ImpactCursor{}, ErrInvalid
	}
	out := make([]KeyImpact, 0, limit)
	err := s.run(false, func(tx transaction) error {
		record, err := s.compromise(tx, ref)
		if err != nil {
			return err
		}
		rev, _, err := s.active(tx)
		if err != nil {
			return err
		}
		if cursor == (ImpactCursor{}) {
			cursor = ImpactCursor{
				authority: s.config.Site.Authority,
				epoch:     s.config.Epoch,
				revision:  rev.Number,
				ref:       ref,
				version:   record.Version,
			}
		}
		if cursor.authority != s.config.Site.Authority || cursor.epoch != s.config.Epoch ||
			cursor.revision != rev.Number || cursor.ref != ref || cursor.version != record.Version ||
			cursor.part < 0 || cursor.part >= len(record.Selectors) {
			return ErrInvalid
		}
		key, err := identity.ParseSPKI(record.SPKI)
		if err != nil {
			return ErrStore
		}
		parts, err := compromisedParts(key, record.Declaration.Component)
		if err != nil {
			return ErrStore
		}
		for cursor.part < len(parts) {
			g, err := s.guard(tx, parts[cursor.part])
			if err != nil || g.Version < record.Version || cursor.after > g.Count {
				return ErrStore
			}
			for cursor.after < g.Count {
				if limit == 0 {
					return nil
				}
				cursor.after++
				limit--
				item, duplicate, err := s.impact(tx, record, cursor)
				if err != nil {
					return err
				}
				if !duplicate {
					out = append(out, item)
				}
			}
			cursor.part++
			cursor.after = 0
		}
		cursor = ImpactCursor{}
		return nil
	})
	if err != nil {
		return nil, ImpactCursor{}, err
	}
	return out, cursor, nil
}

func (s *Store) impact(tx transaction, record CompromiseRecord, cursor ImpactCursor) (KeyImpact, bool, error) {
	var zero KeyImpact
	selector := record.Selectors[cursor.part]
	use, err := read[guardUse](tx, s.config.index("guard-use", selector[:], number(cursor.after)))
	if err != nil || !validID(use.ID) || len(use.Selectors) > 3*composite.MaxTransportCertificates ||
		!slices.Contains(use.Selectors, selector) {
		return zero, false, ErrStore
	}
	v, err := s.reservation(tx, use.ID)
	if err != nil {
		return zero, false, ErrStore
	}
	expected, err := s.impactSelectors(tx, v, record.Ref.Source == LocalCACompromise)
	if err != nil || !slices.Equal(expected, use.Selectors) {
		return zero, false, ErrStore
	}
	// Emit at the earliest matching selector only. No global set grows
	// with the number of affected certificates, even across page breaks.
	for _, previous := range record.Selectors[:cursor.part] {
		if slices.Contains(use.Selectors, previous) {
			return zero, true, nil
		}
	}
	result, err := s.result(tx, use.ID)
	if err != nil && err != ErrMissing {
		return zero, false, err
	}
	return KeyImpact{
		ID:          use.ID,
		Generation:  v.Request.Path.Generation,
		Serial:      v.Request.Serial,
		Fingerprint: result.Fingerprint,
	}, false, nil
}

func (s *Store) impactSelectors(tx transaction, v Reservation, ca bool) ([]Digest, error) {
	public := [][]byte{v.Request.SPKI}
	if ca {
		chain, err := s.chain(tx, v.Request.Path)
		if err != nil {
			return nil, err
		}
		public = nil
		for _, der := range chain.DER {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, ErrStore
			}
			public = append(public, cert.RawSubjectPublicKeyInfo)
		}
	}
	var selectors []Digest
	for _, spki := range public {
		key, err := identity.ParseSPKI(spki)
		if err != nil {
			return nil, ErrStore
		}
		for _, part := range guardParts(key) {
			h := sha256.Sum256(part.GuardMaterial())
			if !slices.Contains(selectors, h) {
				selectors = append(selectors, h)
			}
		}
	}
	return selectors, nil
}
