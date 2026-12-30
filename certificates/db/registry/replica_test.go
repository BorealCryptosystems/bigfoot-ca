// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

func TestReplicaPreparationActivation(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		g := guardOpen(t, s)
		q := revisionInput(f, e.path)
		idA, idB := uuid.New(), uuid.New()
		q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{idA, idB}, MaxAgeSeconds: 60}
		a := activationInput(t, s, q, e)
		replicaA, err := s.StartReplica(idA)
		must(t, err)
		replicaB, err := s.StartReplica(idB)
		must(t, err)
		reject := func() {
			t.Helper()
			if _, err := g.Activate(t.Context(), s, a); err == nil {
				t.Fatal("incomplete readiness activated")
			}
			verifyInitial(t, s)
		}
		reject()
		must(t, g.ConfirmReplica(t.Context(), s, a, replicaA))
		reject()
		must(t, g.ConfirmReplica(t.Context(), s, a, replicaB))
		successorB, err := s.StartReplica(idB)
		must(t, err)
		if err := g.ConfirmReplica(t.Context(), s, a, replicaB); err != ErrConflict {
			t.Fatal("old incarnation confirmed", err)
		}
		reject()
		must(t, g.ConfirmReplica(t.Context(), s, a, successorB))
		now := clock().Add(60 * time.Second)
		s.now = func() time.Time { return now }
		reject()
		must(t, g.ConfirmReplica(t.Context(), s, a, replicaA))
		reject()
		must(t, g.ConfirmReplica(t.Context(), s, a, successorB))
		head, err := g.Activate(t.Context(), s, a)
		must(t, err)
		if head.Number != 2 || head.Candidate != a.Candidate {
			t.Fatal("wrong activation")
		}
		if _, err := g.Activate(t.Context(), s, a); err != ErrConflict {
			t.Fatal("activation repeated", err)
		}
	})
}

func TestReplicaRequirementBinding(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		f := initFixture(t, engine)
		s := f.open(t)
		e := guardIssuer(t, s, f)
		q := revisionInput(f, e.path)
		legacy, err := q.Digest()
		must(t, err)
		a, b := uuid.New(), uuid.New()
		q.Replicas = &ReplicaRequirement{Members: []uuid.UUID{a, b}, MaxAgeSeconds: 60}
		full, err := q.Digest()
		must(t, err)
		q.Replicas.Members = []uuid.UUID{a}
		reduced, err := q.Digest()
		must(t, err)
		if legacy == full || reduced == full {
			t.Fatal("replica policy not bound to approval")
		}
		for _, invalid := range []ReplicaRequirement{
			{Members: []uuid.UUID{a}}, {MaxAgeSeconds: 60},
			{Members: []uuid.UUID{a, a}, MaxAgeSeconds: 60},
			{Members: []uuid.UUID{uuid.Nil}, MaxAgeSeconds: 60},
		} {
			q.Replicas = &invalid
			if _, err := q.Digest(); err != ErrInvalid {
				t.Fatal("invalid replica requirement", err)
			}
		}
	})
}

func TestDecisionRetryBoundaries(t *testing.T) {
	t.Run("confirmed-abort-then-success", func(t *testing.T) {
		calls := 0
		err := retryDecision(t.Context(), func() error {
			calls++
			if calls == 1 {
				return database.ErrTransactionAborted
			}
			return nil
		})
		if err != nil || calls != 2 {
			t.Fatalf("attempts=%d, result=%v", calls, err)
		}
	})
	for _, tc := range []struct {
		name    string
		outcome error
		cancel  bool
		want    error
		calls   int
	}{
		{"uncertain", ErrUncertain, false, ErrUncertain, 1},
		{"refused", ErrConflict, false, ErrConflict, 1},
		{"cancelled", database.ErrTransactionAborted, true, context.Canceled, 1},
		{"exhausted", database.ErrTransactionAborted, false, database.ErrTransactionAborted, 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			err := retryDecision(ctx, func() error {
				calls++
				if tc.cancel {
					cancel()
				}
				return tc.outcome
			})
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("attempts=%d, result=%v", calls, err)
			}
		})
	}
}
