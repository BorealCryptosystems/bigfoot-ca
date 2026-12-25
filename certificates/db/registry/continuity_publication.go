// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// ContinuityTransfer supplies the authenticated production readbacks and
// operator's exclusion of competing writers for one exact transfer. The
// authorization is obtained after the guarded confirmation. Each report
// must bind its client, URL, leaf and the exact accepted and rejected DER.
type ContinuityTransfer struct {
	Candidate     Digest
	Target        Path
	Authorization Digest
	Actor         Digest
	Exclusion     Digest
	Readings      []ContinuityReading
}

// A draft lives outside the active distribution pointer. A number is
// consumed before the provider is contacted. Only activation can promote
// confirmed bytes. No list from the isolated rehearsal can be promoted.
type continuityDraft struct {
	Candidate    Digest
	SourceChange uint64
	Reservation  CRLReservation
	Staged       Digest
	Proof        CRLProof
	Abandoned    Digest
}

func (s *Store) continuityDraft(tx transaction, id uuid.UUID, ref Digest) (continuityDraft, error) {
	d, err := read[continuityDraft](tx, s.config.index("continuity-draft", id[:], ref[:]))
	if err != nil {
		return continuityDraft{}, err
	}
	r := d.Reservation
	if d.Candidate != ref || r.Owner.Generation != id || !validCounter(d.SourceChange) ||
		!validCounter(r.Term) || !validSerial(r.Number) || !present(r.Scope) ||
		d.Proof != (CRLProof{}) && (d.Proof.Reservation != publicHash(r) ||
			!present(d.Staged) || d.Proof.Fingerprint != d.Staged || d.Proof.Number != r.Number ||
			d.Proof.Owner != r.Owner || d.Proof.Covered != r.Sequence || !present(d.Proof.Authorization)) {
		return continuityDraft{}, ErrStore
	}
	prior, err := read[CRLReservation](tx, s.config.index("crl-reservation", r.Scope[:], []byte(r.Number)))
	if err != nil || prior != r {
		return continuityDraft{}, ErrStore
	}
	return d, nil
}

func (s *Store) saveDraft(tx transaction, d continuityDraft) error {
	return write(tx, s.config.index("continuity-draft", d.Reservation.Owner.Generation[:], d.Candidate[:]), d)
}

// A new source decision or publication invalidates the pending transfer.
// Only the charge for this exact successor and snapshot may intervene.
func (s *Store) continuityCharge(tx transaction, v continuityReceipt, h CRLStatus) bool {
	if v.Mode != ContinuousList || h.Change != v.SourceChange+1 {
		return false
	}
	d, err := s.continuityDraft(tx, v.Target.Generation, v.Candidate)
	r := d.Reservation
	return err == nil && !present(d.Abandoned) && d.SourceChange == v.SourceChange &&
		r.Scope == v.Scope && r.Owner == v.Target && r.Term == h.Term+1 && r.Epoch == v.Epoch &&
		r.Revision == v.Revision && r.Number == h.Reserved && r.Sequence == h.Sequence && r.Decisions == h.Decisions
}

// ContinuityPublication exposes only a prepared candidate's isolated local
// publication plan. Build the TBS from NextNumber and the named prefix of
// decisions. No rights are granted by this read. After confirmation the
// second result is the exact authorization to include in the transfer.
func (s *Store) ContinuityPublication(candidate Digest, target Path) (CRLStatus, Digest, error) {
	var h CRLStatus
	var grant Digest
	if !present(candidate) || !validID(target.Generation) || s.recovering() || s.importing {
		return h, grant, ErrInvalid
	}
	err := s.run(false, func(tx transaction) error {
		v, err := read[continuityReceipt](tx, s.config.index("continuity", target.Generation[:], candidate[:]))
		if err != nil {
			return err
		}
		if err = s.recheckContinuity(tx, target, v.Source.Generation, v.Scope, candidate, s.now().UTC()); err != nil {
			return err
		}
		h, err = s.continuityStatus(tx, v)
		if err != nil {
			return err
		}
		grant = h.Published.Authorization
		return nil
	})
	if err != nil {
		return CRLStatus{}, Digest{}, err
	}
	return h, grant, nil
}

func (s *Store) continuityStatus(tx transaction, v continuityReceipt) (CRLStatus, error) {
	var zero CRLStatus
	src, err := s.crlHead(tx, v.SourceScope)
	if err != nil {
		return zero, err
	}
	h := CRLStatus{Policy: v.Policy, Term: 1, Phase: CRLOpen, CRLCheckpoint: CRLCheckpoint{Scope: v.Scope}}
	if v.Mode == ContinuousList {
		h.CRLCheckpoint = src.CRLCheckpoint
		h.Published = CRLProof{}
		h.Term = src.Term + 1
		if !validCounter(h.Term) {
			return zero, ErrConflict
		}
	}
	d, err := s.continuityDraft(tx, v.Target.Generation, v.Candidate)
	if err == nil {
		r := d.Reservation
		if present(d.Abandoned) || r.Scope != v.Scope || r.Owner != v.Target || r.Epoch != v.Epoch || r.Revision != v.Revision ||
			d.SourceChange != v.SourceChange || r.Term != h.Term || r.Sequence != h.Sequence || r.Decisions != h.Decisions {
			return zero, ErrConflict
		}
		h.Reserved = r.Number
		if d.Proof.Number != "" {
			h.Published = d.Proof
		} else {
			h.Pending = &r
			h.Staged = d.Staged
		}
		return h, nil
	}
	if err != ErrMissing {
		return zero, err
	}
	// Burn the rehearsal number. Never produce different bytes with the
	// same number and key. A prior failed partition also consumes numbers.
	h.Reserved, err = h.NextNumber()
	if err != nil {
		return zero, err
	}
	if v.Mode == PartitionedLists {
		prior, err := read[string](tx, s.config.index("partition-bound", v.Scope[:]))
		if err == nil {
			if !validSerial(prior) || crlLess(prior, h.Reserved) {
				return zero, ErrStore
			}
			h.Reserved = prior
		} else if err != ErrMissing {
			return zero, err
		}
	}
	return h, nil
}

func (s *Store) checkContinuityProducer(tx transaction, r CRLReservation, candidate Digest, now time.Time) error {
	if s.recovering() || s.importing || !r.validFor(s) || !present(candidate) {
		return ErrInvalid
	}
	v, err := read[continuityReceipt](tx, s.config.index("continuity", r.Owner.Generation[:], candidate[:]))
	if err != nil {
		return err
	}
	if err = s.recheckContinuity(tx, r.Owner, v.Source.Generation, r.Scope, candidate, now); err != nil {
		return err
	}
	h, err := s.continuityStatus(tx, v)
	if err != nil {
		return err
	}
	if h.Published.Number != "" {
		if h.Published.Reservation != publicHash(r) {
			return ErrConflict
		}
		return nil
	}
	if h.Pending != nil {
		if *h.Pending != r {
			return ErrConflict
		}
		return nil
	}
	n, err := h.NextNumber()
	if err != nil || r.Term != h.Term || r.Number != n ||
		r.Sequence != h.Sequence || r.Decisions != h.Decisions || r.Revision != v.Revision {
		return ErrConflict
	}
	return nil
}

func (s *Store) reserveContinuityCRL(tx transaction, r CRLReservation, candidate Digest) error {
	idx := s.config.index
	v, err := read[continuityReceipt](tx, idx("continuity", r.Owner.Generation[:], candidate[:]))
	if err != nil {
		return err
	}
	if err = s.checkContinuityProducer(tx, r, candidate, s.now().UTC()); err != nil {
		return err
	}
	if err = s.checkPublicationEvidence(tx, v.SourceScope, s.now().UTC()); err != nil {
		return err
	}
	if err = insert(tx, idx("crl-reservation", r.Scope[:], []byte(r.Number)), r); err != nil {
		return err
	}
	d := continuityDraft{Candidate: candidate, SourceChange: v.SourceChange, Reservation: r}
	if err = insert(tx, idx("continuity-draft", r.Owner.Generation[:], candidate[:]), d); err != nil {
		return err
	}
	if v.Mode == PartitionedLists {
		return write(tx, idx("partition-bound", v.Scope[:]), r.Number)
	}
	h, err := s.crlHead(tx, r.Scope)
	if err != nil {
		return err
	}
	charge := continuityDebit{Target: r.Owner.Generation, Candidate: candidate}
	if err = insert(tx, idx("continuity-debit", r.Scope[:], []byte(r.Number)), charge); err != nil {
		return err
	}
	h.Reserved = r.Number
	return s.updateCRL(tx, h)
}

func (s *Store) checkContinuityFence(tx transaction, f publicationFence) error {
	d, err := s.continuityDraft(tx, f.Owner.Generation, f.Candidate)
	r := d.Reservation
	if err != nil || r.Owner != f.Owner || r.Scope != f.Scope || r.Number != f.Number || r.Term != f.Term {
		return ErrStore
	}
	if !present(d.Staged) && !present(d.Abandoned) {
		return ErrBusy
	}
	return nil
}

// AbandonContinuity fences a failed isolated producer after authenticated
// proof of its exclusion. The number stays consumed and a new proposal is
// required. An activated transfer is immutable.
func (g *Guard) AbandonContinuity(ctx context.Context, s *Store, target Path, candidate, actor, exclusion Digest) error {
	if !g.registered(s) || ctx == nil || !present(exclusion) || !present(actor) || !present(candidate) {
		return ErrInvalid
	}
	var ref Digest
	if err := s.run(false, func(tx transaction) error {
		d, err := s.continuityDraft(tx, target.Generation, candidate)
		if err != nil || d.Reservation.Owner != target {
			return ErrConflict
		}
		ref = d.Reservation.Scope
		return nil
	}); err != nil {
		return err
	}
	return g.recoverPublication(ctx, s, ref, actor, func() error {
		return s.runPublication(func(tx transaction) error {
			d, err := s.continuityDraft(tx, target.Generation, candidate)
			if err != nil || d.Reservation.Scope != ref || d.Reservation.Owner != target {
				return ErrConflict
			}
			if err = requireAbsent(tx, s.config.index("continuity-active", target.Generation[:])); err != nil {
				return err
			}
			evidence := struct{ Actor, Exclusion Digest }{actor, exclusion}
			seal := publicHash(evidence)
			if present(d.Abandoned) {
				if d.Abandoned == seal {
					return nil
				}
				return ErrConflict
			}
			d.Abandoned = seal
			if err = insert(tx, s.config.index("continuity-abandoned", target.Generation[:], candidate[:]), evidence); err != nil {
				return err
			}
			return s.saveDraft(tx, d)
		})
	})
}

// A prepared transfer must never stop cold reopening of the old service.
// The higher number belongs only to an isolated successor, with the old
// list, decision prefix and active issuer still intact.
type continuityDebit struct {
	Target    uuid.UUID
	Candidate Digest
}

func (s *Store) isolatedDebit(tx transaction, h CRLStatus) bool {
	debit, err := read[continuityDebit](tx, s.config.index("continuity-debit", h.Scope[:], []byte(h.Reserved)))
	if err != nil || !present(debit.Candidate) || !validID(debit.Target) {
		return false
	}
	d, err := s.continuityDraft(tx, debit.Target, debit.Candidate)
	r := d.Reservation
	if err != nil || r.Owner.Generation == h.Policy.Owner.Generation || r.Term != h.Term+1 ||
		r.Number != h.Reserved || r.Scope != h.Scope || r.Epoch != s.config.Epoch ||
		d.SourceChange+1 != h.Change || r.Decisions != h.Decisions || r.Sequence != h.Sequence {
		return false
	}
	v, err := read[continuityReceipt](tx, s.config.index("continuity", debit.Target[:], debit.Candidate[:]))
	return err == nil && v.Candidate == debit.Candidate && v.Mode == ContinuousList && v.Source == h.Policy.Owner &&
		v.Target == r.Owner && v.Scope == h.Scope && v.SourceChange == d.SourceChange
}
