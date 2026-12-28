// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// CAKeyRevocation selects an exact local CA key. ID is the stable operation
// identifier; Key and Version are the confirmed CAKeyStatus snapshot. This
// target only blocks local use. It cannot revoke the CA certificate at a parent.
type CAKeyRevocation struct {
	ID      uuid.UUID
	SPKI    []byte
	Key     Digest
	Version uint64
}

// RevocationRequest is a previously authorized local decision. Set Issuance
// for an issued certificate, or CAKey for a local CA-key block, never both.
// Actor and Proof are non-secret attribution digests. Component is valid for
// keyCompromise on a leaf or CACompromise on a local key. At is a UTC second.
type RevocationRequest struct {
	CAKey     *CAKeyRevocation `json:",omitempty"`
	Authority uuid.UUID
	Epoch     uint64
	Revision  uint64
	Issuance  uuid.UUID
	Reason    int
	At        time.Time
	Actor     Digest
	Proof     Digest
	Component Digest
}

// CRLDecision is an immutable, scoped journal entry. A decision is durable
// independently of publication. Confirmed coverage means Sequence is at most
// Published.Covered in the same scope, not that the list is still fresh.
type CRLDecision struct {
	Request     RevocationRequest
	Scope       Digest
	Generation  uuid.UUID
	Serial      string
	Fingerprint Digest
	Sequence    uint64
	Previous    Digest
}

type crlDecisionLink struct {
	Issuance uuid.UUID
	Decision Digest
}

func (link crlDecisionLink) matches(d CRLDecision) bool {
	hash, err := d.digest()
	return err == nil && link.Issuance == d.Request.Issuance && link.Decision == hash
}

func (r RevocationRequest) valid() bool {
	return r.CAKey == nil && validID(r.Authority) && validCounter(r.Epoch) && validCounter(r.Revision) &&
		validID(r.Issuance) && present(r.Actor) && present(r.Proof) &&
		r.Reason >= 0 && r.Reason <= 10 && r.Reason != 7 && r.Reason != 8 &&
		(r.Reason == 1 || !present(r.Component)) &&
		!r.At.IsZero() && r.At.Year() > 0 && r.At.Year() <= 9999 && r.At.Location() == time.UTC && r.At.Nanosecond() == 0
}

// Digest returns the canonical journal hash for verifying an ordered prefix.
func (d CRLDecision) Digest() (Digest, error) { return d.digest() }

func (d CRLDecision) digest() (Digest, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return Digest{}, ErrStore
	}
	return sha256.Sum256(raw), nil
}

// RecordRevocation commits the decision, pending work and any key compromise
// in one local transaction. It derives the scope and serial from the original
// receipt, never from the active issuer. Conflicts require reading Revocation.
// With CAKey set, reason 2 instead blocks an exact local CA key. That target is
// restricted to a trusted local operator and must never be forwarded from an
// application request. Read its durable result through Compromise(LocalCACompromise).
// No parent revocation, CRL entry or network request is fabricated.
func (s *Store) RecordRevocation(r RevocationRequest) error {
	if r.CAKey != nil {
		return s.recordCAKeyRevocation(r)
	}
	if s.importing || !r.valid() || r.Authority != s.config.Site.Authority ||
		r.Epoch != s.config.Epoch {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		if err := s.unguardedCRL(tx); err != nil {
			return err
		}
		if err := s.crlRevision(tx, r.Revision); err != nil {
			return err
		}
		return s.recordRevocation(tx, r)
	})
}

// recordRevocation also accepts authenticated historical decisions from
// the exclusive import path. It does not perform admission on its own.
func (s *Store) recordRevocation(tx transaction, r RevocationRequest) error {
	v, err := s.reservation(tx, r.Issuance)
	if err != nil {
		return err
	}
	receipt, err := s.result(tx, r.Issuance)
	if err != nil {
		return err
	}
	return s.recordDecision(tx, r, v, receipt.Fingerprint)
}

func (s *Store) recordDecision(tx transaction, r RevocationRequest, v Reservation, fingerprint Digest) error {
	if v.Request.Protocol == RA {
		if err := requireAbsent(tx, s.config.index("ra-revoke-closed", r.Issuance[:], r.Proof[:])); err != nil {
			return err
		}
	}
	h, err := s.crlHead(tx, v.Request.Publication)
	if err != nil {
		return err
	}
	if !s.scopeMember(tx, h, v.Request.Path.Generation) || !validCounter(h.Sequence+1) {
		return ErrConflict
	}
	d := CRLDecision{
		Request: r, Scope: h.Scope, Generation: v.Request.Path.Generation,
		Serial: v.Request.Serial, Fingerprint: fingerprint, Sequence: h.Sequence + 1, Previous: h.Decisions,
	}
	if err := insert(tx, s.config.index("crl-decision", r.Issuance[:]), d); err != nil {
		return err
	}
	h.Sequence = d.Sequence
	h.Decisions, err = d.digest()
	if err != nil {
		return err
	}
	link := crlDecisionLink{Issuance: r.Issuance, Decision: h.Decisions}
	if err := insert(tx, s.config.index("crl-sequence", h.Scope[:], number(d.Sequence)), link); err != nil {
		return err
	}
	if r.Reason == 1 {
		if err := s.blockRevocation(tx, r.Issuance, r.At, r.Actor, r.Proof, r.Component); err != nil {
			return err
		}
	}
	return s.updateCRL(tx, h)
}

func (s *Store) crlDecision(tx transaction, id uuid.UUID) (CRLDecision, error) {
	d, err := read[CRLDecision](tx, s.config.index("crl-decision", id[:]))
	if err != nil {
		return CRLDecision{}, err
	}
	if d.Request.Issuance != id || !d.Request.valid() || d.Request.Authority != s.config.Site.Authority ||
		!present(d.Scope) || !validID(d.Generation) || !validSerial(d.Serial) || !present(d.Fingerprint) ||
		!validCounter(d.Sequence) || (d.Sequence > 1) != present(d.Previous) {
		return CRLDecision{}, ErrStore
	}
	return d, nil
}

// Revocation returns a local journal entry for an exact issuance, after
// authorization by the caller. It contains attribution, not a public response.
func (s *Store) Revocation(id uuid.UUID) (CRLDecision, error) {
	if !validID(id) {
		return CRLDecision{}, ErrInvalid
	}
	var d CRLDecision
	err := s.run(false, func(tx transaction) error {
		var err error
		d, err = s.crlDecision(tx, id)
		if err != nil {
			return err
		}
		h, err := s.crlHead(tx, d.Scope)
		if err != nil || h.Sequence < d.Sequence || !s.scopeMember(tx, h, d.Generation) {
			return ErrStore
		}
		link, err := read[crlDecisionLink](tx, s.config.index("crl-sequence", d.Scope[:], number(d.Sequence)))
		if err != nil || !link.matches(d) {
			return ErrStore
		}
		return nil
	})
	if err != nil {
		return CRLDecision{}, err
	}
	return d, nil
}

// CRLDecisions returns at most 256 decisions, strictly after the given
// sequence through the supplied snapshot sequence. New decisions cannot
// change the prefix, including across pages or restarts.
func (s *Store) CRLDecisions(ref Digest, through, after uint64, limit int) ([]CRLDecision, error) {
	if limit < 1 || limit > 256 || after > through {
		return nil, ErrInvalid
	}
	entries := make([]CRLDecision, 0, limit)
	err := s.run(false, func(tx transaction) error {
		h, err := s.crlHead(tx, ref)
		if err != nil {
			return err
		}
		if through > h.Sequence {
			return ErrConflict
		}
		for after < through && len(entries) < limit {
			after++
			link, err := read[crlDecisionLink](tx, s.config.index("crl-sequence", ref[:], number(after)))
			if err != nil {
				return ErrStore
			}
			d, err := s.crlDecision(tx, link.Issuance)
			if err != nil || !link.matches(d) || d.Sequence != after || d.Scope != ref || !s.scopeMember(tx, h, d.Generation) {
				return ErrStore
			}
			entries = append(entries, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}
