// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
)

func TestPoPTransitionContextLocal(t *testing.T) {
	exercisePoPTransitionContext(t, false)
}
func TestPoPTransitionContextShared(t *testing.T) {
	exercisePoPTransitionContext(t, true)
}

func exercisePoPTransitionContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		fixture := newPoPContextFixture(t, adapter, owner)
		scenarios := []string{
			"identifier-pending", "identifier-valid", "identifier-invalid",
			"authorization-pending", "authorization-reserved", "authorization-engaged", "authorization-terminal",
		}
		for _, scenario := range scenarios {
			t.Run(scenario, func(t *testing.T) {
				for _, outcome := range []string{
					"success", "before-error", "before-cancel", "after-error", "after-cancel",
					"after-error-cancel", "read-error", "read-cancel", "missing-updater",
				} {
					t.Run(outcome, func(t *testing.T) {
						current := preparePoPTransitionCase(t, fixture, scenario)
						runPoPTransitionOutcome(t, current, outcome)
					})
				}
			})
		}
		for _, kind := range []string{"identifier-invalid", "authorization-pending"} {
			t.Run(kind+"-refusals", func(t *testing.T) {
				for _, refusal := range []string{"nil", "cancelled", "deadline", "foreign-account", "foreign-binding", "invalid-status", "premature-expiry"} {
					if refusal == "premature-expiry" && kind == "identifier-invalid" {
						continue
					}
					t.Run(refusal, func(t *testing.T) {
						current := preparePoPTransitionCase(t, fixture, kind)
						probe := &popContextProbe{DB: owner}
						adapter.db = probe
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						var want error
						invoke := current.invoke
						switch refusal {
						case "nil":
							ctx = nil
						case "cancelled":
							cancel()
							want = context.Canceled
						case "deadline":
							var release context.CancelFunc
							ctx, release = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
							defer release()
							want = context.DeadlineExceeded
						case "foreign-account":
							current.challenge.AccountID = "foreign-account"
							current.authorization.AccountID = "foreign-account"
						case "foreign-binding":
							current.challenge.Token += "foreign-token"
							current.authorization.Identifier.Value += ".foreign"
						case "invalid-status":
							current.challenge.Status = acme.StatusDeactivated
							current.authorization.Status = acme.StatusValid
						case "premature-expiry":
							current.authorization.Status = acme.StatusInvalid
							invoke = func(ctx context.Context) error {
								return adapter.UpdateExpiredAuthorization(ctx, current.authorization)
							}
						}
						err := invoke(ctx)
						if err == nil || want != nil && !errors.Is(err, want) {
							t.Fatalf("refusal lost: %v", err)
						}
						if probe.writes != 0 || probe.legacy != 0 {
							t.Fatal("refusal reached a mutation or a legacy capability")
						}
						current.verify(t, false)
					})
				}
			})
		}
	})
}

func TestPoPExpirationContextLocal(t *testing.T) {
	exercisePoPExpirationContext(t, false)
}
func TestPoPExpirationContextShared(t *testing.T) {
	exercisePoPExpirationContext(t, true)
}

func exercisePoPExpirationContext(t *testing.T, shared bool) {
	exerciseAuthorizationStores(t, shared, func(t *testing.T, adapter *DB, owner storage.DB) {
		// A real deadline exercises the existing server-time predicate without
		// replacing a clock or editing stored policy. The three seconds are fixture
		// lifetime, not a product timeout or a performance requirement.
		expires := time.Now().UTC().Add(3 * time.Second)
		fixture := newPoPContextFixtureWithExpiry(t, adapter, owner, expires)
		for {
			now, err := adapter.orderNow(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !now.Before(expires) {
				break
			}
			timer := time.NewTimer(min(expires.Sub(now), 200*time.Millisecond))
			select {
			case <-timer.C:
			case <-t.Context().Done():
				timer.Stop()
				t.Fatal("expiry fixture observation cancelled")
			}
		}
		for _, outcome := range []string{"success", "before-error", "before-cancel", "after-error", "after-cancel", "read-error"} {
			t.Run(outcome, func(t *testing.T) {
				current := preparePoPTransitionCase(t, fixture, "authorization-expired")
				runPoPTransitionOutcome(t, current, outcome)
			})
		}
	})
}
