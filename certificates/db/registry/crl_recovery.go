// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "github.com/google/uuid"

// CRLRecovery carries the externally authenticated final inventory and
// proof that every former producer has been excluded. The recovery owner
// must verify custody, complete coverage of reservations and decisions,
// signed lists and URL observations before submitting these digests.
// An observed CRL alone is never an upper bound on consumed numbers.
type CRLRecovery struct {
	Authority uuid.UUID
	Epoch     uint64
	Revision  uint64
	Term      uint64
	Attempt   uuid.UUID
	Final     CRLCheckpoint
	Evidence  Digest
	Exclusion Digest
}

// SuspendCRL fences a failed or uncertain producer without releasing its
// number. The same attempt may be resumed after a lost acknowledgement.
// Old records, including any staged DER, remain available for audit.
func (s *Store) SuspendCRL(ref Digest, expectedTerm uint64, attempt uuid.UUID) error {
	if s.effects.Load() != nil || s.recovering() {
		return ErrConflict
	}
	return s.suspendCRL(ref, expectedTerm, attempt, Digest{})
}
func (s *Store) suspendCRL(ref Digest, expectedTerm uint64, attempt uuid.UUID, actor Digest) error {
	if (s.effects.Load() != nil || s.recovering()) && !present(actor) {
		return ErrInvalid
	}
	if s.importing || !validCounter(expectedTerm) || !validCounter(expectedTerm+1) || !validID(attempt) {
		return ErrInvalid
	}
	return s.runPublication(func(tx transaction) error {
		if !present(actor) {
			if err := s.unguardedCRL(tx); err != nil {
				return err
			}
		}
		h, err := s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		if h.Phase == CRLSuspended {
			if h.Term == expectedTerm+1 && h.Recovery == attempt {
				prior, err := read[Digest](tx, s.config.index("crl-hold-actor", ref[:], attempt[:]))
				if err != nil || prior != actor {
					return ErrConflict
				}
				return nil
			}
			return ErrConflict
		}
		if h.Term != expectedTerm {
			return ErrConflict
		}
		if err = insert(tx, s.config.index("crl-hold-actor", ref[:], attempt[:]), actor); err != nil {
			return err
		}
		if err = insert(tx, s.config.index("crl-hold", ref[:], attempt[:]), h); err != nil {
			return err
		}
		h.Term++
		h.Pending = nil
		h.Staged = Digest{}
		h.Recovery = attempt
		h.Phase = CRLSuspended
		return s.updateCRL(tx, h)
	})
}

// ReconcileCRL authorizes only a new publication above the proven bound.
// It cannot repair missing decisions or published bytes. Restore those
// facts independently before retrying. Site-wide recovery and advancing
// the authority epoch remain the offline recovery owner's responsibility.
func (s *Store) ReconcileCRL(proof CRLRecovery) error {
	if s.effects.Load() != nil || s.recovering() {
		return ErrConflict
	}
	return s.reconcileCRL(proof, Digest{})
}
func (s *Store) reconcileCRL(proof CRLRecovery, actor Digest) error {
	if (s.effects.Load() != nil || s.recovering()) && !present(actor) {
		return ErrInvalid
	}
	if s.importing || proof.Authority != s.config.Site.Authority || proof.Epoch != s.config.Epoch ||
		!validCounter(proof.Revision) || !validID(proof.Attempt) || !present(proof.Evidence) ||
		!present(proof.Exclusion) || !validCounter(proof.Term) {
		return ErrInvalid
	}
	bound := proof.Final
	if _, err := bound.NextNumber(); err != nil {
		return err
	}
	return s.runPublication(func(tx transaction) error {
		if !present(actor) {
			if err := s.unguardedCRL(tx); err != nil {
				return err
			}
		}
		rev, _, err := s.active(tx)
		if err != nil {
			return err
		}
		if rev.Number != proof.Revision {
			return ErrConflict
		}
		h, err := s.crlHead(tx, bound.Scope)
		if err != nil {
			return err
		}
		if h.Phase != CRLSuspended || h.Recovery != proof.Attempt || h.Term != proof.Term ||
			crlLess(bound.Reserved, h.Reserved) || h.Sequence != bound.Sequence ||
			h.Decisions != bound.Decisions || h.Published != bound.Published {
			return ErrConflict
		}
		if err = insert(tx, s.config.index("crl-recovery-actor", bound.Scope[:], proof.Attempt[:]), actor); err != nil {
			return err
		}
		if err = insert(tx, s.config.index("crl-recovery", bound.Scope[:], proof.Attempt[:]), proof); err != nil {
			return err
		}
		h.Reserved = bound.Reserved
		h.Phase = CRLRepublishing
		return s.updateCRL(tx, h)
	})
}
