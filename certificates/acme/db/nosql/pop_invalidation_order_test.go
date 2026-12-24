// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
)

// Force both serialization orders at the claim boundary. The third variant
// races the operations and checks the observed winner after reopening.
func TestPoPClaimInvalidationOrdering(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, order := range []string{"claim-first", "invalidate-first", "race"} {
			t.Run(driver+"/"+order, func(t *testing.T) {
				ctx := t.Context()
				path := filepath.Join(t.TempDir(), "store")
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				raw, err := storage.New(driver, path)
				must(err)
				live, err := newMigratedACMEStore(t, raw)
				must(err)
				must(live.ConfigurePoP(1, 1, 32<<10))
				must(live.ReconcilePoP(ctx, time.Now()))
				state := readyPoPSigning(t, live, 110, false)
				must(state.reserve(live))
				auth, err := live.GetAuthorization(ctx, state.order.AuthorizationIDs[0])
				must(err)
				auth.Status = acme.StatusDeactivated
				claimDone := make(chan error, 1)
				invalidDone := make(chan error, 1)
				permitClaim, permitInvalidation := make(chan struct{}), make(chan struct{})
				go func() { <-permitClaim; claimDone <- state.claim(live) }()
				go func() { <-permitInvalidation; invalidDone <- live.UpdateAuthorization(ctx, auth) }()
				var claimed bool
				switch order {
				case "claim-first":
					close(permitClaim)
					claimed = <-claimDone == nil
					close(permitInvalidation)
					must(<-invalidDone)
					if !claimed {
						t.Fatal("eligible claim refused")
					}
				case "invalidate-first":
					close(permitInvalidation)
					err := <-invalidDone
					close(permitClaim)
					claimed = <-claimDone == nil
					must(err)
					if claimed {
						t.Fatal("invalidated order engaged")
					}
				default:
					close(permitClaim)
					close(permitInvalidation)
					claimed = <-claimDone == nil
					must(<-invalidDone)
				}
				live.EndPoPFinalizer(state.order.ID, state.token)
				if state.claim(live) == nil || live.AbortPoPOrder(ctx, state.account.ID, state.order.ProvisionerID, state.order.ID, state.token) == nil {
					t.Fatal("late owner still held authority")
				}
				check := func(store *DB) {
					t.Helper()
					o, err := store.GetOrder(ctx, state.order.ID)
					must(err)
					if o.Status != acme.StatusInvalid || o.CertificateID != "" {
						t.Fatal("invalidated order was published")
					}
					index, err := store.readPoPCapacityIndex()
					must(err)
					if claimed {
						trace, err := store.readPoPTrace(o.ID)
						must(err)
						if !trace.Engaged || trace.Phase != popTraceIncident || !index.Members[o.ID].Incident || index.AccountCounts[state.account.ID] != 1 {
							t.Fatal("uncertain effect lost its capacity")
						}
					} else if len(index.Members) != 0 || index.AccountCounts[state.account.ID] != 0 {
						t.Fatal("unclaimed reservation was not released exactly once")
					}
				}
				check(live)
				must(raw.Close())
				reopened, err := storage.New(driver, path)
				must(err)
				defer func() { must(reopened.Close()) }()
				next, err := New(reopened)
				must(err)
				must(next.ConfigurePoP(1, 1, 32<<10))
				must(next.ReconcilePoP(ctx, time.Now()))
				must(next.SweepPoPBatch(ctx, time.Now().Add(48*time.Hour), 0, 1))
				check(next)
				if state.claim(next) == nil {
					t.Fatal("old owner crossed restart")
				}
				replacement, err := createK04MaintenanceOrder(t, next, state.account.ID, time.Now().Add(time.Hour))
				if claimed {
					if err == nil || !strings.Contains(err.Error(), "capacity is exhausted") || replacement.ID != "" {
						t.Fatalf("incident eviction or wrong saturation result: %v", err)
					}
				} else {
					must(err)
					if _, err := createK04MaintenanceOrder(t, next, state.account.ID, time.Now().Add(time.Hour)); err == nil {
						t.Fatal("released more than one slot")
					}
				}
			})
		}
	}
}

// An uncertain effect consumes capacity even though it has no active
// owner. A restart with lower limits may neither hide it nor reclaim a
// live order. Once only the incident remains, reducing to one is safe.
func TestPoPQuotaReductionRetainsIncident(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(t.TempDir(), "store")
			raw, err := storage.New(driver, path)
			must(err)
			live, err := newMigratedACMEStore(t, raw)
			must(err)
			must(live.ConfigurePoP(2, 2, 32<<10))
			must(live.ReconcilePoP(ctx, time.Now()))
			state := readyPoPSigning(t, live, 111, false)
			must(state.reserve(live))
			must(state.claim(live))
			auth, err := live.GetAuthorization(ctx, state.order.AuthorizationIDs[0])
			must(err)
			auth.Status = acme.StatusDeactivated
			must(live.UpdateAuthorization(ctx, auth))
			live.EndPoPFinalizer(state.order.ID, state.token)
			pending, err := createK04MaintenanceOrder(t, live, state.account.ID, time.Now().Add(time.Hour))
			must(err)
			refuse := func(store *DB) {
				t.Helper()
				blocked, err := createK04MaintenanceOrder(t, store, state.account.ID, time.Now().Add(time.Hour))
				if err == nil || !strings.Contains(err.Error(), "capacity is exhausted") || blocked.ID != "" {
					t.Fatalf("expected capacity refusal: %v", err)
				}
			}
			refuse(live)
			must(raw.Close())
			raw, err = storage.New(driver, path)
			must(err)
			defer func() { must(raw.Close()) }()
			next, err := New(raw)
			must(err)
			for _, capacity := range []int{1, 2} {
				if err := next.ConfigurePoP(capacity, 1, 32<<10); err == nil || !strings.Contains(err.Error(), "capacity") {
					t.Fatalf("reduction hid occupied capacity: %v", err)
				}
			}
			must(next.ConfigurePoP(2, 2, 32<<10))
			must(next.ReconcilePoP(ctx, time.Now()))
			refuse(next)
			if state.claim(next) == nil || next.AbortPoPOrder(ctx, state.account.ID, state.order.ProvisionerID, state.order.ID, state.token) == nil {
				t.Fatal("previous owner reclaimed or aborted the incident")
			}
			order, err := next.GetOrder(ctx, pending.ID)
			must(err)
			if order.Status != acme.StatusPending {
				t.Fatal("reduction changed the live order")
			}
			for range 2 {
				must(next.SweepPoP(ctx, time.Now().Add(48*time.Hour)))
			}
			reduced, err := New(raw)
			must(err)
			must(reduced.ConfigurePoP(1, 1, 32<<10))
			must(reduced.ReconcilePoP(ctx, time.Now()))
			refuse(reduced)
			index, err := reduced.readPoPCapacityIndex()
			must(err)
			trace, err := reduced.readPoPTrace(state.order.ID)
			must(err)
			if len(index.Members) != 1 || !index.Members[state.order.ID].Incident ||
				index.AccountCounts[state.account.ID] != 1 || !trace.Engaged || trace.Phase != popTraceIncident {
				t.Fatal("quota reduction evicted the incident or double-counted the expired order")
			}
		})
	}
}
