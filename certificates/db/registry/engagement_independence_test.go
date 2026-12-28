// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "testing"

func TestEngagementProviderIndependence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		s := site.open(t)
		e := guardIssuer(t, s, site)
		g := guardOpen(t, s)
		b := guardBinding(s)
		b.Class = ProviderEffect
		r, _ := plan(t, e, 27, "late-signature")
		id, err := s.Reserve(r)
		must(t, err)
		f := describeGuard(t, g, s, id, b)
		_, err = g.Commit(t.Context(), f, func() ([]byte, error) { return nil, ErrUncertain })
		if err != ErrUncertain {
			t.Fatal("late effect unresolved", err)
		}
		must(t, s.Close())
		s = site.open(t)
		g = guardOpen(t, s)
		other, body := plan(t, e, 28, "independent-intent")
		next, err := s.Reserve(other)
		must(t, err)
		footprint := describeGuard(t, g, s, next, b)
		_, err = g.Commit(t.Context(), footprint, func() ([]byte, error) { return guardSign(e, body) })
		must(t, err)
		observeState(t, g, s, next, EffectIssued)
		observeState(t, g, s, id, EffectUncertain)
		f = describeGuard(t, g, s, id, b)
		if _, err := g.Commit(t.Context(), f, func() ([]byte, error) {
			t.Fatal("replayed uncertain signature")
			return nil, nil
		}); err != ErrConflict {
			t.Fatal("uncertain operation reusable", err)
		}
	})
}
