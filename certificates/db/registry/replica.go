// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// ReplicaRequirement belongs to the immutable approved proposal. Reducing
// Members or changing its freshness requires another proposal and approval.
// IDs are public configuration identities, not authorization credentials.
type ReplicaRequirement struct {
	Members       []uuid.UUID
	MaxAgeSeconds uint32
}

func (r ReplicaRequirement) valid() bool {
	if len(r.Members) == 0 || len(r.Members) > MaxPlanIssuers || r.MaxAgeSeconds == 0 {
		return false
	}
	seen := make(map[uuid.UUID]bool, len(r.Members))
	for _, id := range r.Members {
		if !validID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// Replica is owned by one local service lifetime. A newly started incarnation
// fences confirmations from the previous process using the same public ID.
// Only the trusted service loader supplies id; never accept it from a request.
type Replica struct {
	store       *Store
	id          uuid.UUID
	incarnation uuid.UUID
}

type replicaIncarnation struct {
	Epoch       uint64
	Incarnation uuid.UUID
}

type replicaOwnerIdentity struct {
	ID          uuid.UUID
	Incarnation uuid.UUID
}

type replicaConfirmation struct {
	Epoch       uint64
	Base        Revision
	Candidate   Digest
	Replica     uuid.UUID
	Incarnation uuid.UUID
	ConfirmedAt time.Time
	ExpiresAt   time.Time
}

// StartReplica registers a process incarnation through the registry backend.
// Calling it again for an ID invalidates earlier confirmations. It grants no
// permission to activate, sign or deliver, and does not open a provider.
func (s *Store) StartReplica(id uuid.UUID) (*Replica, error) {
	if s == nil || !validID(id) || s.importing {
		return nil, ErrInvalid
	}
	incarnation, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrStore
	}
	r := &Replica{store: s, id: id, incarnation: incarnation}
	err = s.run(true, func(tx transaction) error {
		return write(tx, s.config.index("replica-incarnation", id[:]), replicaIncarnation{Epoch: s.Epoch(), Incarnation: incarnation})
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Replica) current(tx transaction) error {
	if r == nil || r.store == nil || !validID(r.id) || !validID(r.incarnation) {
		return ErrInvalid
	}
	current, err := read[replicaIncarnation](tx, r.store.config.index("replica-incarnation", r.id[:]))
	if err != nil {
		return err
	}
	if current.Epoch != r.store.Epoch() || current.Incarnation != r.incarnation {
		return ErrConflict
	}
	return nil
}

func (s *Store) confirmationTime(tx transaction) (time.Time, error) {
	if s.scope == database.SharedTransactions {
		if tx.serverNow == nil {
			return time.Time{}, ErrStore
		}
		return tx.serverNow()
	}
	now := s.now().UTC()
	if now.IsZero() {
		return time.Time{}, ErrStore
	}
	return now, nil
}

// ConfirmReplica performs the same local key, policy and obligation checks as
// validation, then records only public readiness. The providers run before
// the short transaction. A confirmation is not an activation capability.
func (g *Guard) ConfirmReplica(ctx context.Context, s *Store, a Activation, r *Replica) error {
	if r == nil || r.store != s {
		return ErrInvalid
	}
	_, err := g.executeActivation(ctx, s, a, prepareReplicaPlan, r)
	return err
}

func (p *activationPlan) confirmReplica(tx transaction) error {
	r := p.replica
	required := p.proposal.Replicas
	if r == nil || r.store != p.s || required == nil || !required.valid() || !slices.Contains(required.Members, r.id) {
		return ErrInvalid
	}
	if err := r.current(tx); err != nil {
		return err
	}
	now, err := p.s.confirmationTime(tx)
	if err != nil {
		return err
	}
	confirmation := replicaConfirmation{
		Epoch: p.s.Epoch(), Base: p.input.Expected, Candidate: p.input.Candidate,
		Replica: r.id, Incarnation: r.incarnation, ConfirmedAt: now,
		ExpiresAt: now.Add(time.Duration(required.MaxAgeSeconds) * time.Second),
	}
	return write(tx, p.s.config.index("replica-confirmation", p.input.Candidate[:], r.id[:]), confirmation)
}

func (p *activationPlan) checkReplicas(tx transaction) error {
	required := p.proposal.Replicas
	if required == nil {
		if p.g.shared {
			return ErrInvalid
		}
		return nil
	}
	if !required.valid() {
		return ErrInvalid
	}
	now, err := p.s.confirmationTime(tx)
	if err != nil {
		return err
	}
	for _, id := range required.Members {
		c, err := read[replicaConfirmation](tx, p.s.config.index("replica-confirmation", p.input.Candidate[:], id[:]))
		if err != nil {
			return err
		}
		r := &Replica{store: p.s, id: id, incarnation: c.Incarnation}
		if c.Epoch != p.s.Epoch() || c.Replica != id || c.Base != p.input.Expected || c.Candidate != p.input.Candidate ||
			c.ConfirmedAt.IsZero() || now.Before(c.ConfirmedAt) || !now.Before(c.ExpiresAt) ||
			!c.ExpiresAt.Equal(c.ConfirmedAt.Add(time.Duration(required.MaxAgeSeconds)*time.Second)) {
			return ErrConflict
		}
		if err := r.current(tx); err != nil {
			return err
		}
	}
	return nil
}
