// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"testing"
	"time"
)

func awaitGuardQueue(t *testing.T, ctx context.Context, g *Guard, size int) {
	t.Helper()
	for {
		g.mu.Lock()
		n := len(g.queue)
		signal := g.changed
		g.mu.Unlock()
		if n == size {
			return
		}
		select {
		case <-signal:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestGuardWriterPriority(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		a := initFixture(t, engine)
		s := a.open(t)
		e := guardIssuer(t, s, a)
		g := guardOpen(t, s)
		r, tbs := plan(t, e, 60, "waiting")
		id, err := s.Reserve(r)
		must(t, err)
		f := describeGuard(t, g, s, id, guardBinding(s))
		k := incidentKey(t, r.SPKI)
		shared := make(resources)
		shared.key(k, false)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		// Hold a read of only the real subject selector. A later reader could
		// share it if admission ignored the waiting compromise writer.
		active, err := g.acquire(ctx, shared.ordered(), false)
		must(t, err)
		held := true
		defer func() {
			if held {
				g.release(active)
			}
		}()
		block := make(chan error, 1)
		go func() { block <- s.DeclareCompromise(r.SPKI, incidentDecision(s, k)) }()
		awaitGuardQueue(t, ctx, g, 1)
		result := make(chan error, 1)
		calls := 0
		go func() {
			_, err := g.Commit(ctx, f, func() ([]byte, error) {
				calls++
				return guardSign(e, tbs)
			})
			result <- err
		}()
		awaitGuardQueue(t, ctx, g, 2)
		g.release(active)
		held = false
		must(t, <-block)
		if err = <-result; err != ErrConflict || calls != 0 {
			t.Fatal("reader passed priority writer", err, calls)
		}
		observeState(t, g, s, id, EffectReserved)
	})
}

func TestGuardCancellationInFlight(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		a := initFixture(t, engine)
		s := a.open(t)
		e := guardIssuer(t, s, a)
		g := guardOpen(t, s)
		r, tbs := plan(t, e, 61, "in-flight-cancellation")
		id, err := s.Reserve(r)
		must(t, err)
		f := describeGuard(t, g, s, id, guardBinding(s))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		signer := func() ([]byte, error) {
			calls++
			cancel()
			if err := s.Close(); err != ErrBusy {
				t.Fatal("owner released with signer in flight", err)
			}
			p := recovery(t, g, s, id)
			if _, err := g.Reconcile(s, p); err != ErrBusy {
				t.Fatal("reconciled live producer", err)
			}
			return guardSign(e, tbs)
		}
		if out, err := g.Commit(ctx, f, signer); err != context.Canceled || len(out.Leaf) != 0 {
			t.Fatal("canceled delivery", err)
		}
		observeState(t, g, s, id, EffectIssued)
		if _, err = g.Commit(t.Context(), f, signer); err != ErrConflict || calls != 1 {
			t.Fatal("second signing after lost response", err)
		}
	})
}
