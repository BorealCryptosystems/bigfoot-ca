// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestGuardConcurrentDeliveryObservers(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		issuer := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		request, original := deliveryFixture(t, g, s, issuer)
		before := observeState(t, g, s, original.ID, EffectIssued)
		if before.Delivery != DeliveryPending {
			t.Fatal("fixture already released")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		// Hold the real subject guard exclusively until both readers have
		// captured the same pending version and reached guard admission.
		claims := make(resources)
		claims.key(incidentKey(t, request.SPKI), true)
		held, err := g.acquire(ctx, claims.ordered(), false)
		must(t, err)
		locked := true
		defer func() {
			if locked {
				g.release(held)
			}
		}()
		type outcome struct {
			result Result
			err    error
		}
		results := make(chan outcome, 2)
		for range 2 {
			go func() {
				result, err := g.Deliver(ctx, s, original.ID, request.Principal)
				results <- outcome{result, err}
			}()
		}
		awaitGuardQueue(t, ctx, g, 2)
		g.release(held)
		locked = false
		for range 2 {
			got := <-results
			must(t, got.err)
			if !bytes.Equal(got.result.Leaf, original.Leaf) || got.result.ID != original.ID {
				t.Fatal("observer changed original result")
			}
		}
		after := observeState(t, g, s, original.ID, EffectIssued)
		if after.Delivery != DeliveryRecorded || after.Version != before.Version+1 {
			t.Fatal("delivery was not recorded exactly once")
		}
	})
}

func TestGuardDeliveryCheckDoesNotMutate(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		issuer := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		request, original := deliveryFixture(t, g, s, issuer)
		before := observeState(t, g, s, original.ID, EffectIssued)
		if before.Delivery != DeliveryPending {
			t.Fatal("fixture must start before adapter delivery")
		}
		must(t, g.CheckDelivery(t.Context(), s, original.ID, request.Principal))
		if got := observeState(t, g, s, original.ID, EffectIssued); got != before {
			t.Fatal("diagnostic recorded release")
		}
		if err := g.CheckDelivery(t.Context(), s, original.ID, digest("foreign")); err != ErrMissing {
			t.Fatal("foreign principal inspected result", err)
		}
		s.now = func() time.Time { return clock().Add(2 * time.Minute) }
		if err := g.CheckDelivery(t.Context(), s, original.ID, request.Principal); err != ErrConflict {
			t.Fatal("expired result accepted", err)
		}
		if got := observeState(t, g, s, original.ID, EffectIssued); got != before {
			t.Fatal("diagnostic suspended result")
		}
		s.now = clock
		key := incidentKey(t, request.SPKI)
		must(t, s.DeclareCompromise(request.SPKI, incidentDecision(s, key)))
		if err := g.CheckDelivery(t.Context(), s, original.ID, request.Principal); err != ErrConflict {
			t.Fatal("compromised result accepted", err)
		}
		if got := observeState(t, g, s, original.ID, EffectIssued); got != before {
			t.Fatal("diagnostic changed effect after incident")
		}
		if _, err := g.Deliver(t.Context(), s, original.ID, request.Principal); err != ErrConflict {
			t.Fatal("real release ignored incident", err)
		}
	})
}
