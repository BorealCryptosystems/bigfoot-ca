// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestAuthorizationMutationContextLocal(t *testing.T) {
	exerciseAuthorizationStores(t, false, exerciseAuthorizationMutation)
}
func TestAuthorizationMutationContextShared(t *testing.T) {
	exerciseAuthorizationStores(t, true, exerciseAuthorizationMutation)
}

func exerciseAuthorizationMutation(t *testing.T, adapter *DB, owner storage.DB) {
	exerciseAuthorizationRefusals(t, adapter, owner)
	for _, operation := range []string{"create-valid", "create-pending", "validate", "expire", "deactivate", "general"} {
		t.Run(operation, func(t *testing.T) {
			scenarios := []string{"success", "pre-cancel", "expired-context", "nil-context", "before-cancel", "before-error", "after-error", "after-cancel", "after-success-cancel", "missing-capability"}
			if operation != "create-valid" && operation != "create-pending" {
				scenarios = append(scenarios, "read-error", "read-cancel")
			}
			for _, scenario := range scenarios {
				t.Run(scenario, func(t *testing.T) {
					adapter.db = owner
					authorization := &acme.Authorization{
						AccountID: "storage-context-fixture",
						Identifier: acme.Identifier{
							Type:  acme.DNS,
							Value: "authz.example.test",
						},
						Status:    acme.StatusPending,
						ExpiresAt: time.Now().UTC().Add(time.Hour),
					}
					creating := operation == "create-valid" || operation == "create-pending"
					if operation == "create-valid" || operation == "deactivate" {
						authorization.Status = acme.StatusValid
					}
					if operation == "expire" {
						authorization.ExpiresAt = time.Now().UTC().Add(-time.Hour)
					}
					if !creating {
						if err := adapter.CreateAuthorization(t.Context(), authorization); err != nil {
							t.Fatal(err)
						}
					}
					originalStatus := authorization.Status
					switch operation {
					case "validate":
						authorization.Status = acme.StatusValid
					case "expire":
						authorization.Status = acme.StatusInvalid
					case "deactivate":
						authorization.Status = acme.StatusDeactivated
					case "general":
						authorization.Fingerprint = "public-fingerprint"
					}
					invoke := func(ctx context.Context) error {
						switch operation {
						case "create-valid", "create-pending":
							return adapter.CreateAuthorization(ctx, authorization)
						case "validate":
							return adapter.UpdateValidatedAuthorization(ctx, authorization)
						case "expire":
							return adapter.UpdateExpiredAuthorization(ctx, authorization)
						default:
							return adapter.UpdateAuthorization(ctx, authorization)
						}
					}
					probe := &authzContextProbe{DB: owner}
					adapter.db = probe
					t.Cleanup(func() { adapter.db = owner })
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					failure := errors.New("injected storage observation failure")
					expected := error(nil)
					committed := scenario == "success" || scenario == "after-error" || scenario == "after-cancel" || scenario == "after-success-cancel"
					switch scenario {
					case "pre-cancel":
						cancel()
						expected = context.Canceled
					case "expired-context":
						var stop context.CancelFunc
						ctx, stop = context.WithDeadline(t.Context(), time.Now().Add(-time.Hour))
						defer stop()
						expected = context.DeadlineExceeded
					case "nil-context":
						ctx = nil
					case "before-cancel":
						probe.beforeWrite = func() error {
							cancel()
							return nil
						}
						expected = context.Canceled
					case "before-error":
						probe.beforeWrite = func() error { return failure }
						expected = failure
					case "after-error":
						probe.afterWrite = func() error { return failure }
						expected = failure
					case "after-cancel":
						probe.afterWrite = func() error {
							cancel()
							return failure
						}
						expected = failure
					case "after-success-cancel":
						probe.afterWrite = func() error {
							cancel()
							return nil
						}
					case "read-error":
						probe.afterRead = func() error { return failure }
						expected = failure
					case "read-cancel":
						probe.afterRead = func() error {
							cancel()
							return nil
						}
						expected = context.Canceled
					case "missing-capability":
						adapter.db = accountContextReaderOnly{owner}
						expected = database.ErrOpNotSupported
					}
					err := invoke(ctx)
					if scenario == "nil-context" {
						if err == nil {
							t.Fatal("nil context accepted")
						}
					} else if !errors.Is(err, expected) {
						t.Fatalf("mutation diagnostic: got %v, want %v", err, expected)
					}
					if scenario == "after-cancel" && !errors.Is(err, context.Canceled) {
						t.Fatalf("lost accompanying cancellation: %v", err)
					}
					if probe.legacy != 0 || probe.writes > 1 {
						t.Fatalf("legacy call or replay: legacy=%d writes=%d", probe.legacy, probe.writes)
					}
					// Observe using a new adapter over the real store, without reissuing.
					observer := &DB{db: owner}
					if creating && !committed {
						if authorization.ID != "" {
							if _, err := owner.Get(authzTable, []byte(authorization.ID)); !storage.IsErrNotFound(err) {
								t.Fatalf("failed create persisted: %v", err)
							}
						}
						return
					}
					stored, err := observer.getDBAuthz(t.Context(), authorization.ID)
					if err != nil {
						t.Fatal(err)
					}
					want := originalStatus
					if committed {
						want = authorization.Status
					}
					if stored.Status != want {
						t.Fatalf("status %s, want %s", stored.Status, want)
					}
					if operation == "general" {
						wantFingerprint := ""
						if committed {
							wantFingerprint = "public-fingerprint"
						}
						if stored.Fingerprint != wantFingerprint {
							t.Fatal("partial general mutation")
						}
					}
					indexKey, err := popNameAuthorizationKey(stored)
					if err != nil {
						t.Fatal(err)
					}
					indexed, err := owner.Get(popAuthzNameIndexTable, indexKey)
					if stored.Status == acme.StatusValid {
						if err != nil || !bytes.Equal(indexed, []byte(stored.ID)) {
							t.Fatalf("valid authorization index lost: %v", err)
						}
					} else if !storage.IsErrNotFound(err) {
						t.Fatalf("invalid authorization retained index: %v", err)
					}
				})
			}
		})
	}
}

func exerciseAuthorizationRefusals(t *testing.T, adapter *DB, owner storage.DB) {
	scenarios := []string{"unguarded-validation", "terminal-reactivation"}
	if adapter.sqlShared {
		scenarios = append(scenarios, "expired-validation", "premature-expiration")
	}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			adapter.db = owner
			authorization := &acme.Authorization{
				AccountID: "negative-authority-fixture",
				Identifier: acme.Identifier{
					Type:  acme.DNS,
					Value: "refusal.example.test",
				},
				Status:    acme.StatusPending,
				ExpiresAt: time.Now().UTC().Add(time.Hour),
			}
			if scenario == "expired-validation" {
				authorization.ExpiresAt = time.Now().UTC().Add(-time.Hour)
			}
			if scenario == "terminal-reactivation" {
				authorization.Status = acme.StatusInvalid
			}
			original := authorization.Status
			if err := adapter.CreateAuthorization(t.Context(), authorization); err != nil {
				t.Fatal(err)
			}
			authorization.Status = acme.StatusValid
			var err error
			switch scenario {
			case "unguarded-validation":
				err = adapter.UpdateAuthorization(t.Context(), authorization)
			case "terminal-reactivation":
				err = adapter.UpdateValidatedAuthorization(t.Context(), authorization)
			case "expired-validation":
				err = adapter.UpdateValidatedAuthorization(t.Context(), authorization)
			case "premature-expiration":
				authorization.Status = acme.StatusInvalid
				err = adapter.UpdateExpiredAuthorization(t.Context(), authorization)
			}
			if err == nil {
				t.Fatal("invalid transition accepted")
			}
			if (scenario == "expired-validation" || scenario == "premature-expiration") && !errors.Is(err, database.ErrTimeConditionFailed) {
				t.Fatalf("time guard lost: %v", err)
			}
			stored, err := adapter.getDBAuthz(t.Context(), authorization.ID)
			if err != nil || stored.Status != original {
				t.Fatalf("refused transition changed authorization: %v", err)
			}
			key, err := popNameAuthorizationKey(stored)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Get(popAuthzNameIndexTable, key); !storage.IsErrNotFound(err) {
				t.Fatalf("refused transition added index: %v", err)
			}
		})
	}
}
