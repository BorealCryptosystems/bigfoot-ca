// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"math"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
)

// KeyStatus describes the latest irreversible decision on a key or any of
// its components. Version zero means no declaration. Scope the snapshot to
// its authority, recovery epoch, configuration revision and exact key.
type KeyStatus struct {
	Authority uuid.UUID
	Epoch     uint64
	Revision  uint64
	Key       Digest
	Version   uint64
	Blocked   bool
}

type keyGuard struct {
	Material []byte
	// A nonempty owner is the canonical full key of a protected CA.
	// A component cannot be promoted to a separate authority key.
	Owner   []byte
	Count   uint64
	Version uint64
	Last    CompromiseRef
}

type guardUse struct {
	ID uuid.UUID
	// All guard selectors for this subject or issuer chain, for de-duplication.
	Selectors []Digest
}

func guardParts(key identity.PublicKey) []identity.PublicKey {
	return append([]identity.PublicKey{key}, key.Components()...)
}

func (s *Store) guard(tx transaction, part identity.PublicKey) (keyGuard, error) {
	material := part.GuardMaterial()
	if len(material) == 0 {
		return keyGuard{}, ErrInvalid
	}
	h := sha256.Sum256(material)
	g, err := read[keyGuard](tx, s.config.index("key-guard", h[:]))
	if err == ErrMissing {
		// A known identity without its guard must never look clean.
		exact := part.Digest()
		if requireAbsent(tx, s.config.index("guard-use", h[:], number(1))) != nil ||
			requireAbsent(tx, s.config.index("head", []byte("subject"), exact[:])) != nil ||
			requireAbsent(tx, s.config.index("ca-material", exact[:])) != nil {
			return keyGuard{}, ErrStore
		}
		return keyGuard{Material: material}, nil
	}
	if err != nil || !bytes.Equal(g.Material, material) || g.Count > math.MaxInt64 ||
		len(g.Owner) == 0 && g.Count == 0 {
		return keyGuard{}, ErrStore
	}
	if g.Version == 0 {
		if g.Last != (CompromiseRef{}) {
			return keyGuard{}, ErrStore
		}
	} else {
		incident, err := s.compromise(tx, g.Last)
		if err != nil || g.Version != incident.Version || !slices.Contains(incident.Selectors, h) ||
			(len(g.Owner) > 0) != (g.Last.Source == LocalCACompromise) {
			return keyGuard{}, ErrStore
		}
	}
	return g, nil
}

func (s *Store) putGuard(tx transaction, g keyGuard) error {
	hash := sha256.Sum256(g.Material)
	return write(tx, s.config.index("key-guard", hash[:]), g)
}

func (s *Store) keyStatus(tx transaction, key identity.PublicKey) (KeyStatus, error) {
	rev, _, err := s.active(tx)
	if err != nil {
		return KeyStatus{}, err
	}
	status := KeyStatus{
		Authority: s.config.Site.Authority,
		Epoch:     s.config.Epoch,
		Revision:  rev.Number,
		Key:       key.Digest(),
	}
	for _, part := range guardParts(key) {
		g, err := s.guard(tx, part)
		if err != nil {
			return KeyStatus{}, err
		}
		status.Version = max(status.Version, g.Version)
	}
	status.Blocked = status.Version != 0
	return status, nil
}

// KeyStatus reads the key and all its guards in a single snapshot. A clean
// status is not permission to sign. Recheck inside the effect commitment.
func (s *Store) KeyStatus(key identity.PublicKey) (KeyStatus, error) {
	var status KeyStatus
	err := s.run(false, func(tx transaction) error {
		var err error
		status, err = s.keyStatus(tx, key)
		return err
	})
	if err != nil {
		return KeyStatus{}, err
	}
	return status, nil
}

// CAKeyStatus inspects an exact registered CA key, including its components,
// in one read transaction. A component or an unregistered recombination is
// not a CA identity. Blocked keys remain observable. This preflight grants
// no revocation authority and does not reserve a subsequent mutation;
// RecordRevocation rechecks the CA role, revision and key version atomically.
func (s *Store) CAKeyStatus(key identity.PublicKey) (KeyStatus, error) {
	if len(key.Canonical()) == 0 {
		return KeyStatus{}, ErrInvalid
	}
	var status KeyStatus
	err := s.run(false, func(tx transaction) error {
		for _, part := range guardParts(key) {
			g, err := s.guard(tx, part)
			if err != nil {
				return err
			}
			if !bytes.Equal(g.Owner, key.Canonical()) {
				return ErrMissing
			}
		}
		var err error
		status, err = s.keyStatus(tx, key)
		return err
	})
	if err != nil {
		return KeyStatus{}, err
	}
	return status, nil
}

func (s *Store) checkKey(tx transaction, key identity.PublicKey, expected KeyStatus) error {
	status, err := s.keyStatus(tx, key)
	if err != nil {
		return err
	}
	if status.Blocked || status != expected {
		return ErrConflict
	}
	return nil
}

func (s *Store) guardCA(tx transaction, key identity.PublicKey) error {
	owner := key.Canonical()
	for _, part := range guardParts(key) {
		hash := roleDigest(part)
		if err := requireAbsent(tx, s.config.index("managed-role", hash[:])); err != nil {
			return err
		}
		g, err := s.guard(tx, part)
		if err != nil {
			return err
		}
		if g.Version != 0 || len(g.Owner) == 0 && g.Count > 0 || len(g.Owner) > 0 && !bytes.Equal(g.Owner, owner) {
			return ErrConflict
		}
		g.Owner = owner
		if err := s.putGuard(tx, g); err != nil {
			return err
		}
	}
	return nil
}

// Index the reservation, not just completed receipts. A decision can race
// an in-flight effect. Never hide a subsequently recorded, late receipt.
func (s *Store) guardReservation(tx transaction, v Reservation, subject identity.PublicKey, chain Chain) error {
	if err := s.indexGuardUses(tx, v, []identity.PublicKey{subject}, false); err != nil {
		return err
	}
	keys := make([]identity.PublicKey, 0, len(chain.DER))
	for _, der := range chain.DER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ErrStore
		}
		key, err := identity.ParseSPKI(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return ErrStore
		}
		keys = append(keys, key)
	}
	return s.indexGuardUses(tx, v, keys, true)
}

func (s *Store) indexGuardUses(tx transaction, v Reservation, keys []identity.PublicKey, ca bool) error {
	var guards []keyGuard
	use := guardUse{ID: v.ID}
	for _, key := range keys {
		for _, part := range guardParts(key) {
			role := roleDigest(part)
			if err := requireAbsent(tx, s.config.index("mtc-role", role[:])); err != nil {
				return err
			}
			g, err := s.guard(tx, part)
			if err != nil {
				return err
			}
			if (len(g.Owner) > 0) != ca || ca && !bytes.Equal(g.Owner, key.Canonical()) ||
				!v.Historical && g.Version != 0 || g.Count >= math.MaxInt64 {
				return ErrConflict
			}
			selector := sha256.Sum256(g.Material)
			if slices.Contains(use.Selectors, selector) {
				continue
			}
			guards = append(guards, g)
			use.Selectors = append(use.Selectors, selector)
		}
	}
	for i, g := range guards {
		g.Count++
		if err := insert(tx, s.config.index("guard-use", use.Selectors[i][:], number(g.Count)), use); err != nil {
			return err
		}
		if err := s.putGuard(tx, g); err != nil {
			return err
		}
	}
	return nil
}

// CheckNonCAKey rejects a protected or compromised key, including any
// component or known material alias. This snapshot is a preflight, not
// a reservation. Revalidate at activation or commitment.
func (s *Store) CheckNonCAKey(key identity.PublicKey) error {
	return s.run(false, func(tx transaction) error {
		for _, part := range guardParts(key) {
			role := roleDigest(part)
			if err := requireAbsent(tx, s.config.index("mtc-role", role[:])); err != nil {
				return err
			}
			g, err := s.guard(tx, part)
			if err != nil {
				return err
			}
			if len(g.Owner) != 0 || g.Version != 0 {
				return ErrConflict
			}
		}
		return nil
	})
}

// A holder proof made with compromised predecessor material cannot
// authorize a native replacement, even when the new key is healthy.
func (s *Store) checkHolder(tx transaction, original identity.PublicKey) error {
	status, err := s.keyStatus(tx, original)
	if err != nil {
		return err
	}
	if status.Blocked {
		return ErrConflict
	}
	return nil
}
