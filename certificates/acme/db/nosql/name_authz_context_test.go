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
	"github.com/smallstep/nosql/database"
)

func TestNameAuthorizationContextLocal(t *testing.T) {
	exerciseAuthorizationStores(t, false, exerciseNameAuthorizationContext)
}
func TestNameAuthorizationContextShared(t *testing.T) {
	exerciseAuthorizationStores(t, true, exerciseNameAuthorizationContext)
}

func exerciseNameAuthorizationContext(t *testing.T, adapter *DB, owner storage.DB) {
	authorization := &acme.Authorization{
		AccountID: "context-name-fixture",
		Identifier: acme.Identifier{
			Type:  acme.DNS,
			Value: "context-name.example.test",
		},
		Status:    acme.StatusValid,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := adapter.CreateAuthorization(t.Context(), authorization); err != nil {
		t.Fatal(err)
	}
	scenarios := []string{"success", "foreign", "pre-cancel", "nil-context", "page-error", "page-cancel", "read-error", "read-cancel", "missing-capability"}
	if adapter.sqlShared {
		scenarios = append(scenarios, "clock-error", "clock-cancel", "clock-error-cancel")
	}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			probe := &authzContextProbe{DB: owner}
			adapter.db = probe
			t.Cleanup(func() { adapter.db = owner })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failure := errors.New("injected authorization observation failure")
			expected := error(nil)
			account := authorization.AccountID
			switch scenario {
			case "foreign":
				account = "foreign-account"
			case "pre-cancel":
				cancel()
				expected = context.Canceled
			case "nil-context":
				ctx = nil
			case "page-error":
				probe.afterPage = func() error { return failure }
				expected = failure
			case "page-cancel":
				probe.afterPage = func() error {
					cancel()
					return nil
				}
				expected = context.Canceled
			case "read-error":
				probe.afterRead = func() error { return failure }
				expected = failure
			case "read-cancel":
				probe.afterRead = func() error {
					cancel()
					return nil
				}
				expected = context.Canceled
			case "clock-error":
				probe.afterClock = func() error { return failure }
				expected = failure
			case "clock-cancel":
				probe.afterClock = func() error {
					cancel()
					return nil
				}
				expected = context.Canceled
			case "clock-error-cancel":
				probe.afterClock = func() error {
					cancel()
					return failure
				}
				expected = failure
			case "missing-capability":
				adapter.db = accountContextReaderOnly{owner}
				expected = database.ErrOpNotSupported
			}
			valid, err := adapter.HasValidNameAuthorization(ctx, account, authorization.Identifier, false)
			if scenario == "nil-context" {
				if err == nil {
					t.Fatal("nil context accepted")
				}
			} else if !errors.Is(err, expected) {
				t.Fatalf("name diagnostic: got %v, want %v", err, expected)
			}
			if scenario == "clock-error-cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("clock lost companion cause: %v", err)
			}
			if valid != (scenario == "success") {
				t.Fatalf("name decision: %v", valid)
			}
			if probe.legacy != 0 || probe.writes != 0 || probe.pages > 1 {
				t.Fatal("name observation used legacy call, mutation or extra page")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := adapter.ACMEDecisionNow(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("clock lost cancellation: %v", err)
	}
}
