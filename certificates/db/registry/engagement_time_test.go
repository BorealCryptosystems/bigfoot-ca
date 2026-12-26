// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestEngagementResultObservationTime(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		for _, rollback := range []bool{false, true} {
			name := "completed"
			if rollback {
				name = "clock-rollback"
			}
			t.Run(name, func(t *testing.T) {
				site := initFixture(t, engine)
				s := site.open(t)
				issuer := guardIssuer(t, s, site)
				g := guardOpen(t, s)
				request, tbs := plan(t, issuer, 59, name)
				id, err := s.Reserve(request)
				must(t, err)
				observed := clock().Add(time.Second)
				if rollback {
					observed = clock().Add(-time.Second)
				}
				calls := 0
				_, err = g.Commit(t.Context(),
					describeGuard(t, g, s, id, guardBinding(s)),
					func() ([]byte, error) {
						calls++
						der := sign(t, issuer, tbs)
						s.now = func() time.Time { return observed }
						return der, nil
					})
				if rollback {
					if err != ErrUncertain {
						t.Fatal("rollback invented completion", err)
					}
				} else {
					must(t, err)
				}
				must(t, s.Close())
				s = site.open(t)
				g = guardOpen(t, s)
				state, err := g.Observe(s, id)
				must(t, err)
				if rollback {
					if state.State != EffectUncertain || !state.ResultObservedAt.IsZero() {
						t.Fatal("uncertain effect gained timestamp", state)
					}
					if _, err := g.Deliver(t.Context(), s, id, request.Principal); err == nil {
						t.Fatal("uncertain result released")
					}
				} else {
					if state.State != EffectIssued || !state.ResultObservedAt.Equal(observed) {
						t.Fatal("result timestamp lost across reopen", state)
					}
					_, err := g.Deliver(t.Context(), s, id, request.Principal)
					must(t, err)
					repeated, err := g.Observe(s, id)
					must(t, err)
					if !repeated.ResultObservedAt.Equal(observed) {
						t.Fatal("delivery replaced result timestamp")
					}
				}
				_, err = g.Commit(t.Context(),
					describeGuard(t, g, s, id, guardBinding(s)),
					func() ([]byte, error) {
						calls++
						return sign(t, issuer, tbs), nil
					})
				if err == nil || calls != 1 {
					t.Fatal("reopen authorized a second signing", calls, err)
				}
				must(t, s.Close())
			})
		}
	})
}

func TestEngagementMissingTimestampIsNotInvented(t *testing.T) {
	// Old observations have no timestamp. Keeping the field omitted preserves
	// their canonical hash; reading them cannot invent a completion deadline.
	original := Observation{State: EffectIssued}
	raw, err := json.Marshal(original)
	must(t, err)
	if bytes.Contains(raw, []byte("ResultObservedAt")) {
		t.Fatal("missing timestamp changes the old wire shape")
	}
	var restored Observation
	must(t, json.Unmarshal(raw, &restored))
	if !restored.ResultObservedAt.IsZero() || restored != original {
		t.Fatal("reading invented a result time")
	}
}
