// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/google/uuid"
)

// checkClosure is the local half of final retirement. It relies on the
// operator's separate attestation for external commitments and inventories.
// It reads the transaction's latest state, not an earlier preparation view.
// Work is bounded by the endpoint records, one chain and one archived list,
// independent of the number of certificates issued in this generation.
func (s *Store) checkClosure(tx transaction, id uuid.UUID, scope Digest, at time.Time) error {
	if !validID(id) || at.IsZero() {
		return ErrInvalid
	}
	if err := s.checkDNAuthority(tx, id); err != nil {
		return err
	}
	idx := s.config.index
	g, err := read[generation](tx, idx("generation", id[:]))
	if err != nil || !present(g.KeyRef) || len(g.Key) == 0 {
		return ErrStore
	}
	owner, err := tx.get(idx("keyref", g.KeyRef[:]))
	if err != nil || !bytes.Equal(owner, id[:]) {
		return ErrStore
	}
	o, err := s.obligations(tx, id)
	if err != nil {
		return err
	}
	// NotAfter is inclusive, even for a certificate already revoked.
	if scope != o.Scope || o.Reserved != o.Fulfilled+o.Rejected || o.Fulfilled != 0 && !at.After(o.LastExpiry) {
		return ErrConflict
	}
	if o.Fulfilled != 0 {
		if err := s.checkClosedLeaf(tx, o, o.Longest); err != nil {
			return err
		}
	}
	if o.Reserved != 0 && o.LastReservation != o.Longest {
		if err := s.checkClosedLeaf(tx, o, o.LastReservation); err != nil {
			return err
		}
	}
	if !present(scope) {
		if requireAbsent(tx, idx("crl-owner", id[:])) != nil {
			return ErrStore
		}
		return nil
	}
	return s.checkClosedScope(tx, o)
}

func (s *Store) checkClosedLeaf(tx transaction, o obligations, id uuid.UUID) error {
	v, err := s.reservation(tx, id)
	if err != nil || v.Request.Path.Generation != o.Generation ||
		id == o.Longest && v.Request.Publication != o.LongestPublication ||
		id == o.LastReservation && present(o.Scope) && o.Reserved > o.BeforeScope && v.Request.Publication != o.Scope {
		return ErrStore
	}
	r, err := s.result(tx, id)
	if err == ErrMissing && o.Rejected != 0 && id != o.Longest {
		record, err := s.effect(tx, v)
		if err != nil || record.State != EffectRejected {
			return ErrStore
		}
		return nil
	}
	if err != nil {
		return ErrStore
	}
	cert, err := x509.ParseCertificate(r.Leaf)
	if err != nil || sha256.Sum256(cert.RawTBSCertificate) != v.Request.TBSHash ||
		cert.NotAfter.After(o.LastExpiry) || id == o.Longest &&
		(o.Fingerprint != r.Fingerprint || !cert.NotAfter.Equal(o.LastExpiry)) {
		return ErrStore
	}
	idx := s.config.index
	for _, k := range [][]byte{
		idx("qualified", o.Generation[:], []byte(v.Request.Serial)),
		idx("issued-der", r.Fingerprint[:]),
		idx("intent", []byte(v.Request.Protocol), v.Request.Intent[:]),
	} {
		link, err := read[uuid.UUID](tx, k)
		if err != nil || link != id {
			return ErrStore
		}
	}
	return nil
}

func (s *Store) checkClosedScope(tx transaction, o obligations) error {
	ref := o.Scope
	idx := s.config.index
	h, err := s.crlHead(tx, ref)
	if err != nil || !s.scopeMember(tx, h, o.Generation) {
		return ErrStore
	}
	if h.Phase != CRLOpen || h.Pending != nil || h.Reserved != h.Published.Number || h.Published.Covered != h.Sequence {
		return ErrConflict
	}
	if _, err = s.chain(tx, h.Policy.Owner); err != nil {
		return ErrStore
	}
	for _, raw := range h.Policy.urls() {
		d := sha256.Sum256([]byte(raw))
		binding, err := read[Digest](tx, idx("crl-url", d[:]))
		if err != nil || binding != ref {
			return ErrStore
		}
	}
	publication := []byte("publication")
	cursor, err := read[head](tx, idx("head", publication, ref[:]))
	local := o.Reserved - o.BeforeScope
	// A continuous handover shares the global publication index. The
	// end of the old generation is the frozen offset of its successor.
	var offset uint64
	binding, bindErr := s.membership(tx, o.Generation)
	if bindErr == nil {
		if binding.Scope != ref {
			return ErrStore
		}
		offset = binding.Offset
	} else if bindErr != ErrMissing {
		return bindErr
	}
	end := offset + local
	if end < offset {
		return ErrStore
	}
	if h.Policy.Owner.Generation != o.Generation {
		next, err := read[uuid.UUID](tx, idx("continuity-successor", o.Generation[:]))
		if err != nil {
			return ErrStore
		}
		successor, err := s.membership(tx, next)
		if err != nil || successor.Scope != ref || successor.Offset != end {
			return ErrStore
		}
	} else if cursor.Count != end {
		return ErrStore
	}
	if cursor.Count == 0 {
		if err != ErrMissing || end != 0 {
			return ErrStore
		}
	} else if err != nil || cursor.Count < end || len(cursor.Material) != 0 {
		return ErrStore
	}
	if local != 0 {
		last, err := read[uuid.UUID](tx, idx("entry", publication, ref[:], number(end)))
		if err != nil || last != o.LastReservation {
			return ErrStore
		}
	}
	if requireAbsent(tx, idx("entry", publication, ref[:], number(cursor.Count+1))) != nil ||
		requireAbsent(tx, idx("crl-sequence", ref[:], number(h.Sequence+1))) != nil {
		return ErrStore
	}
	if h.Sequence != 0 {
		link, err := read[crlDecisionLink](tx, idx("crl-sequence", ref[:], number(h.Sequence)))
		if err != nil || link.Decision != h.Decisions {
			return ErrStore
		}
		d, err := s.crlDecision(tx, link.Issuance)
		if err != nil || !link.matches(d) || d.Scope != ref || !s.scopeMember(tx, h, d.Generation) || d.Sequence != h.Sequence {
			return ErrStore
		}
	}
	if h.Reserved == "" {
		return nil
	}
	// Confirmation already verified the signed snapshot and read back all
	// routes. Retention checks exact historical bytes, not current freshness
	// or permission to sign another list after the last leaf has expired.
	n := []byte(h.Reserved)
	proof, err := read[CRLProof](tx, idx("crl-proof", ref[:], n))
	if err != nil || proof != h.Published {
		return ErrStore
	}
	r, err := read[CRLReservation](tx, idx("crl-reservation", ref[:], n))
	if err != nil || r.Scope != ref || r.Number != proof.Number || r.Owner != proof.Owner ||
		r.Sequence != proof.Covered || r.Decisions != h.Decisions {
		return ErrStore
	}
	_, err = s.loadList(tx, proof.Fingerprint)
	return err
}
