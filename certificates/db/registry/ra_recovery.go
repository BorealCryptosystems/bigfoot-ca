// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"

	"github.com/google/uuid"
)

// SettleRAIssue is for the owner of an independently witnessed RA journal.
// A route is mandatory even if the reservation transaction never ran. Seal
// the route or the concrete reservation before reporting non-departure.
// This transaction races both Reserve and dispatch on their own records.
// It grants no right to sign, call a provider, deliver, or recover a DER.
func (g *Guard) SettleRAIssue(s *Store, sel Selection, as Assignment, serial string) (EffectState, error) {
	if !g.registered(s) || s.recovering() || s.importing || !validSerial(serial) ||
		!as.Valid() || as.Epoch != s.Epoch() || as.Authority != s.AuthorityID() || sel.Protocol != RA {
		return "", ErrInvalid
	}
	key, err := sel.normalize()
	if err != nil || !present(key.CSRHash) || key.SignedCSRHash != key.CSRHash {
		return "", ErrInvalid
	}
	var state EffectState
	err = s.run(true, func(tx transaction) error {
		if err := g.checkDomains(s, tx); err != nil {
			return err
		}
		assigned, found, err := s.previousRoute(tx, key)
		if err != nil {
			return err
		}
		if !found || assigned != as {
			return ErrConflict
		}
		idx := s.config.index
		id, err := read[uuid.UUID](tx, idx("intent", []byte(RA), key.Intent[:]))
		proof := publicHash(struct {
			Route  route
			Serial string
		}{route{Request: key, Assignment: assigned}, serial})
		if !present(proof) {
			return ErrInvalid
		}
		if err == ErrMissing {
			// An incomplete intent index cannot hide a known reservation.
			other, e := read[uuid.UUID](tx, idx("qualified", as.Path.Generation[:], []byte(serial)))
			if e == nil {
				prior, lookup := s.reservation(tx, other)
				if lookup != nil || prior.Request.Serial != serial || prior.Request.Path.Generation != as.Path.Generation ||
					prior.Request.Protocol == RA && prior.Request.Intent == key.Intent {
					return ErrStore
				}
			} else if e != ErrMissing {
				return e
			}
			// A missing name alone cannot justify a terminal refusal. The durable
			// fence is checked in the same transaction as each new reservation.
			fence := idx("ra-closed", key.Intent[:])
			prior, e := read[Digest](tx, fence)
			switch {
			case e == ErrMissing:
				if e = insert(tx, fence, proof); e != nil {
					return e
				}
			case e != nil:
				return e
			case prior != proof:
				return ErrConflict
			}
			state = EffectRejected
			return nil
		}
		if err != nil {
			return err
		}
		v, err := s.reservation(tx, id)
		if err != nil {
			return ErrStore
		}
		r := v.Request
		if r.Protocol != RA || r.Operation != Issue || r.Assignment != as || r.Path != as.Path || r.Serial != serial ||
			r.Provisioner != sha256.Sum256([]byte(sel.Provisioner)) || r.Intent != key.Intent || r.Principal != key.Principal || r.RequestHash != key.RequestHash || r.CSRHash != key.CSRHash {
			return ErrConflict
		}
		e, err := s.effect(tx, v)
		if err != nil {
			return err
		}
		state = e.State
		switch e.State {
		case EffectReserved:
			// No signing plan ever acquired this reservation. Persist a refusal,
			// preserving the serial and the generation's retirement accounting.
			e.Plan = intent{ID: id, Domain: s.config.Site.Domain, Request: publicHash(v), Authorization: proof}
			e.Commitment = publicHash(e.Plan)
			e.At = s.now().UTC()
		case EffectUncertain:
			if e.Dispatched {
				return nil
			}
		default:
			return nil
		}
		e.Recovery = proof
		state = EffectRejected
		return s.rejectEffect(tx, e, v)
	})
	if err != nil {
		return "", err
	}
	return state, nil
}

// SealRARevocation prevents a late write for this exact mandate. The caller
// first authenticates the journal and original issuance, then either reads
// the winning decision or releases its claim only after a successful seal.
// A distinct mandate for the same certificate is not suppressed.
func (g *Guard) SealRARevocation(s *Store, v Reservation, leaf, proof Digest) error {
	if !g.registered(s) || s.recovering() || s.importing || !validID(v.ID) || v.Request.Protocol != RA ||
		v.Request.Assignment.Epoch != s.Epoch() || v.Request.Assignment.Authority != s.AuthorityID() ||
		!present(proof) || !present(leaf) {
		return ErrInvalid
	}
	return s.run(true, func(tx transaction) error {
		if err := g.checkDomains(s, tx); err != nil {
			return err
		}
		current, err := s.reservation(tx, v.ID)
		if err != nil || publicHash(current) != publicHash(v) {
			return ErrStore
		}
		receipt, err := s.result(tx, v.ID)
		if err != nil || receipt.Fingerprint != leaf {
			return ErrStore
		}
		if _, err = s.crlDecision(tx, v.ID); err == nil {
			return ErrConflict
		}
		if err != ErrMissing {
			return err
		}
		key := s.config.index("ra-revoke-closed", v.ID[:], proof[:])
		prior, err := read[Digest](tx, key)
		if err == ErrMissing {
			return insert(tx, key, leaf)
		}
		if err != nil {
			return err
		}
		if prior != leaf {
			return ErrStore
		}
		return nil
	})
}
