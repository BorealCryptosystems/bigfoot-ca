// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/google/uuid"
)

// A production report covers both populations. For a shared list, each
// client must accept the successor's bytes for the old leaf and reject
// stale bytes. In a partition the other list must be rejected.
func (t ContinuityTransfer) readings(v continuityReceipt, old CRLStatus, next CRLProof) error {
	if !present(v.Sample) || !present(v.TrialLeaf) || len(v.Clients) == 0 ||
		len(v.Clients) > 16 || len(t.Readings) > 16*32 {
		return ErrInvalid
	}
	type observation struct {
		Client Digest
		URL    string
		Leaf   Digest
	}
	type outcomes struct{ Good, Bad Digest }
	want := make(map[observation]outcomes)
	before, after := old.Published.Fingerprint, next.Fingerprint
	if before == after || !present(before) || !present(after) || v.TrialList == after {
		return ErrConflict
	}
	for _, client := range v.Clients {
		for _, u := range old.Policy.urls() {
			oldResult := outcomes{before, after}
			if v.Mode == ContinuousList {
				oldResult = outcomes{after, before}
			}
			want[observation{client, u, v.Sample}] = oldResult
		}
		for _, u := range v.Policy.urls() {
			want[observation{client, u, v.TrialLeaf}] = outcomes{after, before}
		}
	}
	if len(t.Readings) != len(want) {
		return ErrConflict
	}
	for _, r := range t.Readings {
		if !present(r.Report) || len(r.URL) > 2048 || r.Candidate != t.Candidate {
			return ErrInvalid
		}
		k := observation{r.Client, r.URL, r.Leaf}
		result, ok := want[k]
		if !ok || result.Good != r.Accepted || result.Bad != r.Rejected {
			return ErrConflict
		}
		delete(want, k)
	}
	return nil
}

type transferSnapshot struct {
	receipt  continuityReceipt
	previous CRLStatus
	draft    continuityDraft
	raw      []byte
}

func (s *Store) transferFacts(tx transaction, q Proposal, target IssuerSpec, ref Digest, at time.Time, t ContinuityTransfer) (transferSnapshot, error) {
	var zero transferSnapshot
	id := target.Path.Generation
	if target.State != decision.Active || !validID(target.ContinuityFrom) || t.Target != target.Path ||
		t.Candidate != ref || !present(t.Actor) || !present(t.Exclusion) || !present(t.Authorization) {
		return zero, ErrInvalid
	}
	if err := s.recheckContinuity(tx, target.Path, target.ContinuityFrom, target.CRLScope, ref, at); err != nil {
		return zero, err
	}
	idx := s.config.index
	v, err := read[continuityReceipt](tx, idx("continuity", id[:], ref[:]))
	if err != nil {
		return zero, err
	}
	old := q.issuer(target.ContinuityFrom)
	if old.Path != v.Source || old.CRLScope != v.SourceScope || v.KeyRef != target.KeyRef ||
		v.Mode == ContinuousList && old.State != decision.RevocationOnly {
		return zero, ErrConflict
	}
	source, err := s.crlHead(tx, v.SourceScope)
	if err != nil {
		return zero, err
	}
	if source.Published.Owner != source.Policy.Owner || source.Published.Covered != source.Sequence ||
		source.Phase != CRLOpen || source.Pending != nil || source.Published.Number == "" {
		return zero, ErrConflict
	}
	if err = s.checkConfirmedPublication(tx, source, at); err != nil {
		return zero, err
	}
	d, err := s.continuityDraft(tx, id, ref)
	if err != nil {
		return zero, err
	}
	if present(d.Abandoned) || d.Proof.Authorization != t.Authorization || d.Proof.Owner != target.Path ||
		d.Reservation.Revision != v.Revision || d.Reservation.Epoch != v.Epoch ||
		d.Reservation.Scope != v.Scope || d.SourceChange != v.SourceChange {
		return zero, ErrConflict
	}
	if v.Mode == ContinuousList {
		if !s.continuityCharge(tx, v, source) {
			return zero, ErrConflict
		}
	} else {
		top, err := read[string](tx, idx("partition-bound", v.Scope[:]))
		if err != nil || top != d.Proof.Number || d.Reservation.Term != 1 ||
			d.Reservation.Sequence != 0 || present(d.Reservation.Decisions) {
			return zero, ErrConflict
		}
	}
	auth, err := read[Digest](tx, idx("crl-authorization", v.Scope[:], []byte(d.Proof.Number)))
	if err != nil || auth != t.Authorization {
		return zero, ErrConflict
	}
	raw, err := s.loadList(tx, d.Staged)
	if err != nil || !currentList(raw, at) || at.Before(d.Proof.ThisUpdate) || !at.Before(d.Proof.NextUpdate) {
		return zero, ErrConflict
	}
	if err = t.readings(v, source, d.Proof); err != nil {
		return zero, err
	}
	return transferSnapshot{receipt: v, previous: source, draft: d, raw: raw}, nil
}

// Signature and full decision-prefix checks run outside the activation
// transaction. Recheck the same immutable references under its fence.
func (s *Store) checkContinuityTransfer(q Proposal, target IssuerSpec, ref Digest, at time.Time, t ContinuityTransfer) error {
	var checked transferSnapshot
	err := s.run(false, func(tx transaction) error {
		var err error
		checked, err = s.transferFacts(tx, q, target, ref, at, t)
		return err
	})
	if err != nil {
		return err
	}
	old, err := s.PublishedCRL(checked.receipt.SourceScope, at)
	if err != nil || sha256.Sum256(old) != checked.previous.Published.Fingerprint {
		return ErrConflict
	}
	return s.verifyCRL(checked.receipt.Policy, checked.draft.Reservation, checked.raw, at)
}

type transferredScope struct {
	Revision  uint64
	Candidate Digest
	Scope     Digest
	Name      Digest
	Origin    uuid.UUID
	Offset    uint64
	Mandate   Digest
	Dossier   Digest
}

// The active row is written in the same transaction as the revision
// pointer. Preparation, even for the same name, creates no such row.
func (s *Store) membership(tx transaction, id uuid.UUID) (transferredScope, error) {
	idx := s.config.index
	m, err := read[transferredScope](tx, idx("continuity-active", id[:]))
	if err != nil {
		return transferredScope{}, err
	}
	seal, err := read[Digest](tx, idx("continuity-seal", id[:]))
	if err != nil || seal != publicHash(m) {
		return transferredScope{}, ErrStore
	}
	ref, err := read[Digest](tx, idx("activation", number(m.Revision)))
	if err != nil || ref != m.Candidate || !validID(m.Origin) || !present(m.Mandate) {
		return transferredScope{}, ErrStore
	}
	v, err := read[continuityReceipt](tx, idx("continuity", id[:], ref[:]))
	if err != nil || v.Candidate != ref || v.Target.Generation != id || v.Name != m.Name ||
		v.Scope != m.Scope || v.Revision+1 != m.Revision || publicHash(v) != m.Dossier {
		return transferredScope{}, ErrStore
	}
	serial, err := read[Digest](tx, idx("issuer-trial-serial", m.Name[:], []byte(v.TrialSerial)))
	if err != nil || serial != v.TrialLeaf {
		return transferredScope{}, ErrStore
	}
	return m, nil
}

func (s *Store) scopeOrigin(tx transaction, id uuid.UUID, ref Digest) (uuid.UUID, error) {
	m, err := s.membership(tx, id)
	if err == ErrMissing {
		return id, nil
	}
	if err != nil || m.Scope != ref {
		return uuid.Nil, ErrStore
	}
	return m.Origin, nil
}

func (s *Store) scopeMember(tx transaction, h CRLStatus, id uuid.UUID) bool {
	if id == h.Policy.Owner.Generation {
		return true
	}
	origin, err := s.scopeOrigin(tx, h.Policy.Owner.Generation, h.Scope)
	if err != nil || origin == h.Policy.Owner.Generation {
		return false
	}
	mine, err := s.scopeOrigin(tx, id, h.Scope)
	if err != nil || mine != origin {
		return false
	}
	bound, err := read[Digest](tx, s.config.index("crl-owner", id[:]))
	return err == nil && bound == h.Scope
}

func (s *Store) activateContinuity(tx transaction, q Proposal, target IssuerSpec, ref Digest, at time.Time, t ContinuityTransfer) error {
	checked, err := s.transferFacts(tx, q, target, ref, at, t)
	if err != nil {
		return err
	}
	v, h, d := checked.receipt, checked.previous, checked.draft
	id, idx := target.Path.Generation, s.config.index
	binding := transferredScope{
		Revision: q.Expected + 1, Candidate: ref, Scope: v.Scope, Name: v.Name,
		Origin: id, Mandate: publicHash(t), Dossier: publicHash(v),
	}
	if !present(binding.Mandate) || !present(binding.Dossier) {
		return ErrInvalid
	}
	if v.Mode == PartitionedLists {
		if err = requireAbsent(tx, idx("crl-head", v.Scope[:])); err != nil {
			return err
		}
		if err = s.bindObligationScope(tx, id, v.Scope); err != nil {
			return err
		}
		for _, u := range v.Policy.urls() {
			key := sha256.Sum256([]byte(u))
			if err = insert(tx, idx("crl-url", key[:]), v.Scope); err != nil {
				return err
			}
		}
		h = CRLStatus{CRLCheckpoint: CRLCheckpoint{Scope: v.Scope}, Phase: CRLOpen}
	} else {
		binding.Origin, err = s.scopeOrigin(tx, v.Source.Generation, v.SourceScope)
		if err != nil {
			return err
		}
		prior, err := read[head](tx, idx("head", []byte("publication"), v.Scope[:]))
		if err != nil || prior.Count == 0 || len(prior.Material) != 0 {
			return ErrStore
		}
		binding.Offset = prior.Count
		o, err := s.obligations(tx, id)
		if err != nil || o.Reserved != 0 || present(o.Scope) {
			return ErrConflict
		}
		o.Scope = v.Scope
		if err = s.saveObligations(tx, o); err != nil {
			return err
		}
		if err = insert(tx, idx("continuity-successor", v.Source.Generation[:]), id); err != nil {
			return err
		}
	}
	if err = insert(tx, idx("issuer-trial-serial", v.Name[:], []byte(v.TrialSerial)), v.TrialLeaf); err != nil {
		return err
	}
	if err = insert(tx, idx("continuity-seal", id[:]), publicHash(binding)); err != nil {
		return err
	}
	if err = insert(tx, idx("continuity-active", id[:]), binding); err != nil {
		return err
	}
	if err = insert(tx, idx("continuity-transfer", id[:]), t); err != nil {
		return err
	}
	if err = insert(tx, idx("crl-owner", id[:]), v.Scope); err != nil {
		return err
	}
	if err = insert(tx, idx("crl-proof", v.Scope[:], []byte(d.Proof.Number)), d.Proof); err != nil {
		return err
	}
	h.Policy = v.Policy
	h.Term = d.Reservation.Term
	h.Reserved = d.Proof.Number
	h.Published = d.Proof
	return s.updateCRL(tx, h)
}
