// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// obligations summarizes the whole generation across recertifications. The
// reservation and receipt rows are create-only. Each increments its own count
// exactly once in the same transaction, even when importing historical DER.
// A missing receipt is never inferred to be a failed signature.
type obligations struct {
	Generation uuid.UUID
	Change     uint64
	Scope      Digest
	// Earlier reservations keep their original external publications. Only
	// later reservations belong in the local publication index.
	BeforeScope        uint64
	Reserved           uint64
	LastReservation    uuid.UUID
	Fulfilled          uint64
	Rejected           uint64 `json:",omitempty"`
	LastExpiry         time.Time
	Longest            uuid.UUID
	LongestPublication Digest
	Fingerprint        Digest
}

func (o obligations) valid() bool {
	if !validID(o.Generation) || !validCounter(o.Change) || o.Fulfilled > o.Reserved || o.Rejected > o.Reserved-o.Fulfilled ||
		o.Reserved >= o.Change || o.Fulfilled >= o.Change ||
		o.BeforeScope > o.Reserved || !present(o.Scope) && o.BeforeScope != 0 {
		return false
	}
	changes := uint64(1) + o.Reserved + o.Fulfilled + o.Rejected
	if present(o.Scope) {
		changes++
	}
	if o.Change != changes || o.Reserved == 0 && o.LastReservation != uuid.Nil ||
		o.Reserved != 0 && !validID(o.LastReservation) {
		return false
	}
	if o.Fulfilled == 0 {
		return o.LastExpiry.IsZero() && o.Longest == uuid.Nil && !present(o.Fingerprint) && !present(o.LongestPublication)
	}
	return !o.LastExpiry.IsZero() && validID(o.Longest) && present(o.Fingerprint) && present(o.LongestPublication)
}

// The independent append-only change index detects a torn pointer or a
// partial restore. A coherent rollback of all rows still requires checking
// the external frozen inventory before opening the registry for writes.
func (s *Store) obligations(tx transaction, id uuid.UUID) (obligations, error) {
	idx := s.config.index
	raw, err := tx.get(idx("obligations", id[:]))
	var o obligations
	if err != nil || canonical(raw, &o) != nil || o.Generation != id || !o.valid() {
		return obligations{}, ErrStore
	}
	mark, err := read[Digest](tx, idx("obligation-change", id[:], number(o.Change)))
	if err != nil || mark != sha256.Sum256(raw) ||
		requireAbsent(tx, idx("obligation-change", id[:], number(o.Change+1))) != nil {
		return obligations{}, ErrStore
	}
	return o, nil
}

func (s *Store) saveObligations(tx transaction, o obligations) error {
	o.Change++
	if !o.valid() {
		return ErrConflict
	}
	raw, err := json.Marshal(o)
	if err != nil || len(raw) > maxRecord {
		return ErrStore
	}
	idx := s.config.index
	if err := insert(tx, idx("obligation-change", o.Generation[:], number(o.Change)), sha256.Sum256(raw)); err != nil {
		return err
	}
	if tx.set(idx("obligations", o.Generation[:]), raw) != nil {
		return ErrStore
	}
	return nil
}

func (s *Store) initObligations(tx transaction, id uuid.UUID) error {
	if err := requireAbsent(tx, s.config.index("obligations", id[:])); err != nil {
		return err
	}
	return s.saveObligations(tx, obligations{Generation: id})
}

func (s *Store) bindObligationScope(tx transaction, id uuid.UUID, ref Digest) error {
	o, err := s.obligations(tx, id)
	if err != nil {
		return err
	}
	if present(o.Scope) || !present(ref) {
		return ErrConflict
	}
	// Binding a pre-existing opaque publication would silently reinterpret
	// historical leaves. Conversion must establish the local scope first.
	idx := s.config.index
	if err := requireAbsent(tx, idx("head", []byte("publication"), ref[:])); err != nil {
		return err
	}
	if err := requireAbsent(tx, idx("entry", []byte("publication"), ref[:], number(1))); err != nil {
		return err
	}
	o.BeforeScope = o.Reserved
	o.Scope = ref
	return s.saveObligations(tx, o)
}

func (s *Store) trackObligation(tx transaction, v Reservation) error {
	o, err := s.obligations(tx, v.Request.Path.Generation)
	if err != nil {
		return err
	}
	if present(o.Scope) && o.Scope != v.Request.Publication {
		return ErrConflict
	}
	o.Reserved++
	o.LastReservation = v.ID
	return s.saveObligations(tx, o)
}

// Called only after inserting the unique receipt for the verified leaf.
// Completion order need not match reservation order or validity order.
func (s *Store) fulfillObligation(tx transaction, id uuid.UUID, der []byte) error {
	v, err := s.reservation(tx, id)
	if err != nil {
		return ErrStore
	}
	o, err := s.obligations(tx, v.Request.Path.Generation)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.NotAfter.IsZero() || sha256.Sum256(cert.RawTBSCertificate) != v.Request.TBSHash {
		return ErrStore
	}
	o.Fulfilled++
	if cert.NotAfter.After(o.LastExpiry) {
		o.LastExpiry = cert.NotAfter.UTC()
		o.Longest = id
		o.LongestPublication = v.Request.Publication
		o.Fingerprint = sha256.Sum256(der)
	}
	return s.saveObligations(tx, o)
}
