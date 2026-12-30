// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "bytes"

type crlReplicaOwner struct {
	Replica     replicaOwnerIdentity
	Reservation CRLReservation
}

// bindCRLReplica is in the reservation transaction, before provider dispatch.
// A different process cannot clear this pending slot merely because it has
// no local goroutine for it. Immutable evidence remains after retirement.
func (g *Guard) bindCRLReplica(s *Store, tx transaction, r CRLReservation) error {
	if !g.shared {
		return nil
	}
	owner := g.replicas[s]
	if err := owner.current(tx); err != nil {
		return err
	}
	return insert(tx, s.config.index("crl-replica", r.Scope[:], []byte(r.Number)), crlReplicaOwner{
		Replica: replicaOwnerIdentity{ID: owner.id, Incarnation: owner.incarnation}, Reservation: r,
	})
}

// On a new incarnation, the old one can no longer authorize or stage results
// through NoSQL. Retire only its unfinished slots, preserving every consumed
// number, reservation and staged result. An external call may still finish;
// its old incarnation cannot publish it or overwrite a successor's result.
func (s *Store) cleanReplicaCRLs(owner *Replica) error {
	return s.runPublication(func(tx transaction) error {
		if err := owner.current(tx); err != nil {
			return err
		}
		prefix := s.config.index("crl-head")
		return tx.walk(func(key, raw []byte) error {
			if !bytes.HasPrefix(key, prefix) {
				return nil
			}
			var h CRLStatus
			if canonical(raw, &h) != nil || !bytes.Equal(key, s.config.index("crl-head", h.Scope[:])) {
				return ErrStore
			}
			if h.Pending == nil || present(h.Staged) {
				return nil
			}
			r := *h.Pending
			binding, err := read[crlReplicaOwner](tx, s.config.index("crl-replica", r.Scope[:], []byte(r.Number)))
			if err != nil {
				return err
			}
			if binding.Reservation != r || !validID(binding.Replica.ID) || !validID(binding.Replica.Incarnation) {
				return ErrStore
			}
			if binding.Replica.ID != owner.id || binding.Replica.Incarnation == owner.incarnation {
				return nil
			}
			return s.clearIncompleteCRL(tx, r)
		})
	})
}
