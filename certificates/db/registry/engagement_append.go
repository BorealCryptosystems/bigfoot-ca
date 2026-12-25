// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"

	"github.com/google/uuid"
)

// A transactional effect is an append of existing public evidence, not
// another signature. Both the index and exact payload are committed at
// the destination. Sealed is a permanent non-commit fence for this intent.
type appendFact struct {
	Source     uuid.UUID
	Commitment Digest
	Index      uint64
	Payload    []byte
	Sealed     bool
}

func (g *Guard) target(id uuid.UUID) *Store {
	for _, s := range g.stores {
		if s.config.Site.Domain == id {
			return s
		}
	}
	return nil
}

// CommitAppend records existing signed evidence in a distinct, exclusively
// owned local domain. The adapter binds its exact payload before engagement.
func (g *Guard) CommitAppend(ctx context.Context, f Footprint, der []byte) (Result, error) {
	if g == nil || f.owner != g || f.store == nil || f.plan.Binding.Class != TransactionalEffect ||
		len(der) > maxDER || sha256.Sum256(der) != f.plan.Binding.Payload {
		return Result{}, ErrInvalid
	}
	if err := verifyResult(f.reserved.Request, f.chain, der, f.store.now()); err != nil {
		return Result{}, err
	}
	t, err := g.engage(ctx, f)
	if err != nil {
		return Result{}, err
	}
	defer g.release(t)
	if err = f.dispatch(ctx); err != nil {
		return Result{}, err
	}
	if err = f.appendEffect(ctx, der); err != nil {
		return Result{}, ErrUncertain
	}
	return f.finish(der)
}

func (f Footprint) appendEffect(ctx context.Context, der []byte) error {
	b := f.plan.Binding
	if len(der) == 0 || len(der) > maxDER || sha256.Sum256(der) != b.Payload {
		return ErrInvalid
	}
	s := f.owner.target(b.Target)
	if s == nil {
		return ErrConflict
	}
	ref := publicHash(f.plan)
	return s.run(true, func(tx transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f.owner.checkDomains(s, tx); err != nil {
			return err
		}
		idx := s.config.index
		key := idx("effect-count", b.Provider[:])
		n, err := read[uint64](tx, key)
		if err != nil && err != ErrMissing {
			return err
		}
		if !validCounter(n + 1) {
			return ErrConflict
		}
		fact := appendFact{Source: f.plan.Domain, Commitment: ref, Index: n + 1, Payload: der}
		if err := insert(tx, idx("effect-append", ref[:]), fact); err != nil {
			return err
		}
		if err := insert(tx, idx("effect-entry", b.Provider[:], number(n+1)), ref); err != nil {
			return err
		}
		if err := insert(tx, idx("effect-linked", ref[:]), n+1); err != nil {
			return err
		}
		return write(tx, key, n+1)
	})
}

// Recovery never appends. A missing fact is made definitive by sealing
// the destination against a later append in the same exclusive transaction.
func (g *Guard) observeAppend(e effectRecord) (appendFact, error) {
	var fact appendFact
	b := e.Plan.Binding
	s := g.target(b.Target)
	if s == nil {
		return fact, ErrConflict
	}
	err := s.runReconciliation(func(tx transaction) error {
		if err := g.checkDomains(s, tx); err != nil {
			return err
		}
		idx := s.config.index
		key := idx("effect-append", e.Commitment[:])
		var err error
		fact, err = read[appendFact](tx, key)
		if err == ErrMissing {
			if requireAbsent(tx, idx("effect-linked", e.Commitment[:])) != nil {
				return ErrStore
			}
			fact = appendFact{Source: e.Plan.Domain, Commitment: e.Commitment, Sealed: true}
			return insert(tx, key, fact)
		}
		if err != nil || fact.Commitment != e.Commitment || fact.Source != e.Plan.Domain {
			return ErrStore
		}
		if fact.Sealed {
			if fact.Index != 0 || len(fact.Payload) != 0 || requireAbsent(tx, idx("effect-linked", e.Commitment[:])) != nil {
				return ErrStore
			}
			return nil
		}
		back, err := read[uint64](tx, idx("effect-linked", e.Commitment[:]))
		if err != nil || back != fact.Index {
			return ErrStore
		}
		link, err := read[Digest](tx, idx("effect-entry", b.Provider[:], number(fact.Index)))
		if err != nil || link != e.Commitment || !validCounter(fact.Index) || len(fact.Payload) > maxDER || sha256.Sum256(fact.Payload) != b.Payload {
			return ErrStore
		}
		n, err := read[uint64](tx, idx("effect-count", b.Provider[:]))
		if err != nil || n < fact.Index {
			return ErrStore
		}
		return nil
	})
	return fact, err
}
