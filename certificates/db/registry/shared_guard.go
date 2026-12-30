// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// Shared reports whether the guard uses shared NoSQL decisions. It is a
// transport capability, never an authorization or a liveness assertion.
func (g *Guard) Shared() bool { return g != nil && g.shared }

// NewSharedGuard opens process-local provider admission over shared NoSQL
// decisions. Each participant must be visible with its exact independently
// supplied identity in every participant connection: coupled authorities must
// belong to one atomic database. Separate databases cannot be treated as an
// atomic participant group. No transaction surrounds a provider call.
// Start it before serving, with the stable ID from operator configuration.
func NewSharedGuard(stores []*Store, wait time.Duration, capacity int, id uuid.UUID) (*Guard, error) {
	if !validID(id) || len(stores) == 0 || len(stores) > MaxPlanIssuers || wait <= 0 || capacity < 1 || capacity > MaxPlanBindings {
		return nil, ErrInvalid
	}
	seen := make(map[uuid.UUID]bool, len(stores))
	domains := make([]uuid.UUID, 0, len(stores))
	for _, s := range stores {
		if s == nil || s.scope != database.SharedTransactions || s.importing || !s.config.valid() || s.effects.Load() != nil {
			return nil, ErrInvalid
		}
		if seen[s.config.Site.Domain] {
			return nil, ErrConflict
		}
		seen[s.config.Site.Domain] = true
		domains = append(domains, s.config.Site.Domain)
	}
	slices.SortFunc(domains, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	check := &Guard{domains: domains}
	// Read through each connection, not through independent peer views.
	// This rejects missing, foreign and differently configured participants.
	for _, s := range stores {
		if err := s.run(false, func(tx transaction) error {
			if _, err := s.confirmationTime(tx); err != nil {
				return err
			}
			for _, peer := range stores {
				if tx.peer == nil {
					return ErrStore
				}
				related, err := tx.peer(peer.config)
				if err != nil {
					return err
				}
				if err := check.checkDomains(peer, related); err != nil && err != ErrMissing {
					return err
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	incarnation, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrStore
	}
	replicas := make(map[*Store]*Replica, len(stores))
	for _, s := range stores {
		replicas[s] = &Replica{store: s, id: id, incarnation: incarnation}
	}
	// Fence the previous incarnation across every coupled participant in one
	// NoSQL transaction. Invalid domains or a partial write cannot fence only
	// part of a still running group.
	if err := stores[0].decision(context.Background(), func(tx transaction) error {
		for _, s := range stores {
			related, err := tx.peer(s.config)
			if err != nil {
				return err
			}
			if err := check.checkDomains(s, related); err == ErrMissing {
				if err := insert(related, s.config.index("effect-domains"), domains); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
			if err := write(related, s.config.index("replica-incarnation", id[:]), replicaIncarnation{Epoch: s.Epoch(), Incarnation: incarnation}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	g, err := newGuard(stores, wait, capacity, replicas)
	if err != nil {
		return nil, err
	}
	for _, s := range g.stores {
		if err := s.cleanReplicaCRLs(replicas[s]); err != nil {
			for _, other := range g.stores {
				other.effects.CompareAndSwap(g, nil)
			}
			return nil, err
		}
	}
	return g, nil
}

// decisionPeers reads all coupled authorities in the transaction making the
// durable decision. Serializable NoSQL mutations order conflicts with a peer
// compromise without a cross-connection atomicity assumption.
func (g *Guard) decisionPeers(s *Store, tx transaction, check func(*Store, transaction, int) error) error {
	if !g.shared || !g.registered(s) || tx.peer == nil {
		return ErrInvalid
	}
	for i, peer := range g.stores {
		if !g.registered(peer) {
			return ErrClosed
		}
		related, err := tx.peer(peer.config)
		if err != nil {
			return err
		}
		if err := g.replicas[peer].current(related); err != nil {
			return err
		}
		if err := check(peer, related, i); err != nil {
			return err
		}
	}
	return nil
}

// inspectPeers takes one shared snapshot; local registries retain their
// existing ordered per-owner checks under the process guard.
func (g *Guard) inspectPeers(s *Store, check func(*Store, transaction, int) error) error {
	if g.shared {
		return s.run(false, func(tx transaction) error { return g.decisionPeers(s, tx, check) })
	}
	for i, peer := range g.stores {
		if err := peer.run(false, func(tx transaction) error { return check(peer, tx, i) }); err != nil {
			return err
		}
	}
	return nil
}
