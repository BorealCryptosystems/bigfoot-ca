// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"testing"
	"time"
)

// Engagement is not a permanent signing right. A local security decision
// committed before dispatch must be observed in the dispatch transaction.
func TestGuardDispatchCurrentAuthorization(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, change := range []string{"compromise", "expiry"} {
			t.Run(change, func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				e := guardIssuer(t, s, site)
				g := guardOpen(t, s)
				key, _, _ := incidentPairs(t)
				request, _ := planWithKey(t, e, 71, change, key.RawDER())
				id, err := s.Reserve(request)
				must(t, err)
				f := describeGuard(t, g, s, id, guardBinding(s))
				ticket, err := g.engage(t.Context(), f)
				must(t, err)
				defer g.release(ticket)
				if change == "compromise" {
					must(t, blockTestSubject(s, key.RawDER(), incidentDecision(s, key)))
				} else {
					s.now = func() time.Time { return f.expiry.Add(time.Second) }
				}
				if err := f.dispatch(t.Context()); err != ErrConflict {
					t.Fatalf("obsolete authorization dispatched: %v", err)
				}
				effect, _, err := g.lookup(s, id)
				must(t, err)
				if effect.Dispatched || effect.State != EffectUncertain {
					t.Fatal("refused dispatch changed the durable effect")
				}
			})
		}
	})
}
