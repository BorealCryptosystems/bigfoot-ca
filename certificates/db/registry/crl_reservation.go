// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "github.com/google/uuid"

// CRLReservation is the immutable, one-shot signing plan. TBSHash covers
// the exact unsigned TBSCertList. Sequence pins the prefix of decisions.
// The producer must be the authenticated local worker, never a remote input.
type CRLReservation struct {
	Scope     Digest
	Owner     Path
	Term      uint64
	Epoch     uint64
	Revision  uint64
	Producer  uuid.UUID
	Number    string
	Sequence  uint64
	Decisions Digest
	TBSHash   Digest
}

// ReserveCRL consumes exactly one number before signing. Only the winner
// may sign. On an uncertain outcome the producer must reconcile without
// repeating the operation, including after reopening the database.
func (s *Store) ReserveCRL(r CRLReservation) error {
	if s.importing || !r.validFor(s) {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		if err := s.unguardedCRL(tx); err != nil {
			return err
		}
		return s.reserveCRL(tx, r)
	})
}

func (r CRLReservation) validFor(s *Store) bool {
	return present(r.TBSHash) && validID(r.Producer) && validSerial(r.Number) &&
		r.Epoch == s.config.Epoch && validCounter(r.Revision)
}

// Once installed, the durable participant set precludes restarting through
// a legacy, unguarded mutation before the coordinator has been reopened.
func (s *Store) unguardedCRL(tx transaction) error {
	if s.effects.Load() != nil || s.recovering() {
		return ErrConflict
	}
	return requireAbsent(tx, s.config.index("effect-domains"))
}

func (s *Store) crlRevision(tx transaction, number uint64) error {
	rev, _, err := s.active(tx)
	if err != nil {
		return err
	}
	if rev.Number != number {
		return ErrInvalid
	}
	return nil
}

func (s *Store) reserveCRL(tx transaction, r CRLReservation) error {
	if err := s.crlRevision(tx, r.Revision); err != nil {
		return err
	}
	h, err := s.crlHead(tx, r.Scope)
	if err != nil {
		return err
	}
	next, err := h.NextNumber()
	if err != nil || h.Phase == CRLSuspended || h.Pending != nil || next != r.Number ||
		h.Sequence != r.Sequence || h.Decisions != r.Decisions || h.Term != r.Term || h.Policy.Owner != r.Owner {
		return ErrConflict
	}
	if err = s.crlKey(tx, r.Owner); err != nil {
		return err
	}
	if err = insert(tx, s.config.index("crl-reservation", r.Scope[:], []byte(r.Number)), r); err != nil {
		return err
	}
	h.Reserved = r.Number
	h.Pending = &r
	return s.updateCRL(tx, h)
}
