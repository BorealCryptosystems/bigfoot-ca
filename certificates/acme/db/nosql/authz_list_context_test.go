// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Inject an error or cancellation after a real storage observation.
type authzListProbe struct {
	storage.DB
	cancel  context.CancelFunc
	failure error
	calls   int
}

func (p *authzListProbe) ListContext(ctx context.Context, table []byte) ([]*database.Entry, error) {
	p.calls++
	entries, err := p.DB.(database.ContextLister).ListContext(ctx, table)
	if p.cancel != nil {
		p.cancel()
	}
	return entries, errors.Join(err, p.failure)
}

func TestAuthorizationListContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "authz.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseAuthorizationListContext(t, raw)
		})
	}
}

func TestAuthorizationListContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			raw, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseAuthorizationListContext(t, raw)
		})
	}
}

func exerciseAuthorizationListContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			db, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			account := "list-" + name
			var wantID string
			for _, id := range []string{account, "foreign-" + name} {
				authz := &acme.Authorization{
					AccountID: id,
					Identifier: acme.Identifier{
						Type:  "dns",
						Value: "fixture.example.test",
					},
					Status:    acme.StatusPending,
					ExpiresAt: time.Now().UTC().Add(time.Hour),
				}
				if err := db.CreateAuthorization(t.Context(), authz); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := owner.Del(authzTable, []byte(authz.ID)); err != nil {
						t.Error(err)
					}
				})
				if id == account {
					wantID = authz.ID
				}
			}
			rows, err := db.GetAuthorizationsByAccountID(t.Context(), account)
			if err != nil || len(rows) != 1 || rows[0].ID != wantID || rows[0].Identifier.Value != "fixture.example.test" || rows[0].Status != acme.StatusPending {
				t.Fatalf("account filter or authorization changed: %v", err)
			}
			if rows, err := db.GetAuthorizationsByAccountID(t.Context(), "absent-account"); err != nil || len(rows) != 0 {
				t.Fatalf("empty account list changed: %v", err)
			}
			for _, scenario := range []string{"nil", "entry-canceled", "expired", "cancel", "error", "both", "missing-capability"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					native := errors.New("injected authorization list observation failure")
					probe := &authzListProbe{DB: owner}
					db.db = probe
					defer func() { db.db = owner }()
					var cause error
					wantCalls := 0
					switch scenario {
					case "nil":
						ctx = nil
					case "entry-canceled":
						cancel()
						cause = context.Canceled
					case "expired":
						var release context.CancelFunc
						ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
						defer release()
						cause = context.DeadlineExceeded
					case "cancel", "both":
						probe.cancel = cancel
						cause = context.Canceled
						wantCalls = 1
					case "error":
						wantCalls = 1
					case "missing-capability":
						db.db = struct{ storage.DB }{owner}
						cause = database.ErrOpNotSupported
					}
					if scenario == "error" || scenario == "both" {
						probe.failure = native
					}
					rows, err := db.GetAuthorizationsByAccountID(ctx, account)
					if rows != nil || err == nil || probe.calls != wantCalls || cause != nil && !errors.Is(err, cause) {
						t.Fatalf("partial list, lost cause or repeated read: %v", err)
					}
					if probe.failure != nil && !errors.Is(err, native) {
						t.Fatal("native list error lost")
					}
				})
			}
			t.Run("malformed-record", func(t *testing.T) {
				key := []byte("malformed-list-row")
				if err := raw.Set(authzTable, key, []byte("{")); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := raw.Del(authzTable, key); err != nil {
						t.Error(err)
					}
				}()
				if rows, err := db.GetAuthorizationsByAccountID(t.Context(), account); err == nil || rows != nil {
					t.Fatal("malformed record produced a successful or partial list")
				}
			})
		})
	}
}
