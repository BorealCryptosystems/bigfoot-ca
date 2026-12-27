// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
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

// Faults surround real reads and commits; no transaction or store is simulated.
type accountContextProbe struct {
	storage.DB
	reads, writes int
	afterRead     func([]byte, []byte) error
	beforeUpdate  func() error
	afterUpdate   func() error
}

func (p *accountContextProbe) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	p.reads++
	value, err := p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
	if p.afterRead != nil {
		if fault := p.afterRead(bucket, key); fault != nil {
			value, err = nil, fault
		}
	}
	return database.FinishContextRead(ctx, value, err)
}

func (p *accountContextProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.writes++
	if p.beforeUpdate != nil {
		if err := p.beforeUpdate(); err != nil {
			return database.FinishContextUpdate(ctx, tx, err)
		}
	}
	err := p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	if err == nil && p.afterUpdate != nil {
		err = p.afterUpdate()
	}
	return database.FinishContextUpdate(ctx, tx, err)
}

type accountContextReaderOnly struct{ storage.DB }

func (p accountContextReaderOnly) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

func TestAccountMutationContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "accounts.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseAccountMutationContext(t, store)
		})
	}
}

func TestAccountMutationContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated account store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated account store")
				}
			})
			exerciseAccountMutationContext(t, store)
		})
	}
}

func exerciseAccountMutationContext(t *testing.T, raw storage.DB) {
	t.Helper()
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			for _, operation := range []string{"create", "rotate"} {
				t.Run(operation, func(t *testing.T) {
					for _, scenario := range []string{
						"success", "nil-context", "pre-cancel", "expired", "read-cancel", "read-error",
						"old-index-error", "before-write-cancel", "before-write-error", "after-commit-cancel", "after-commit-error",
						"after-commit-both", "missing-reader", "missing-updater",
					} {
						t.Run(scenario, func(t *testing.T) {
							adapter, err := New(owner)
							if err != nil {
								t.Fatal(err)
							}
							oldKey, newKey := rolloverInteractionKey(t), rolloverInteractionKey(t)
							account := &acme.Account{
								Status:          acme.StatusValid,
								Key:             oldKey,
								ProvisionerName: "context-fixture",
							}
							if operation == "rotate" {
								if err := adapter.CreateAccount(t.Context(), account); err != nil {
									t.Fatal(err)
								}
							}
							oldID, newID := rolloverInteractionID(t, oldKey), rolloverInteractionID(t, newKey)
							t.Cleanup(func() {
								for _, item := range []struct {
									table []byte
									key   string
								}{
									{
										table: accountTable,
										key:   account.ID,
									},
									{
										table: accountByKeyIDTable,
										key:   oldID,
									},
									{
										table: accountByKeyIDTable,
										key:   newID,
									},
								} {
									if item.key != "" {
										if err := raw.Del(item.table, []byte(item.key)); err != nil {
											t.Error("fixture cleanup failed")
										}
									}
								}
							})
							ctx, cancel := context.WithCancel(t.Context())
							defer cancel()
							fault := errors.New("injected account storage failure")
							probe := &accountContextProbe{DB: owner}
							adapter.db = probe
							var want error
							calls := 1
							committed := scenario == "success" || scenario == "after-commit-cancel" || scenario == "after-commit-error" || scenario == "after-commit-both"
							switch scenario {
							case "nil-context":
								ctx = nil
								calls = 0
							case "pre-cancel":
								cancel()
								want = context.Canceled
								calls = 0
							case "expired":
								var release context.CancelFunc
								ctx, release = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
								defer release()
								want = context.DeadlineExceeded
								calls = 0
							case "read-cancel":
								// The shared creation path has no pre-transaction read.
								if operation == "create" && adapter.sqlShared {
									probe.beforeUpdate = func() error { cancel(); return nil }
								} else {
									probe.afterRead = func(table, key []byte) error {
										target := oldID
										if operation == "rotate" {
											target = newID
										}
										if bytes.Equal(table, accountByKeyIDTable) && string(key) == target {
											cancel()
										}
										return nil
									}
									calls = 0
								}
								want = context.Canceled
							case "read-error":
								if operation == "create" && adapter.sqlShared {
									probe.beforeUpdate = func() error { return fault }
								} else {
									probe.afterRead = func(table, key []byte) error {
										target := oldID
										if operation == "rotate" {
											target = newID
										}
										if bytes.Equal(table, accountByKeyIDTable) && string(key) == target {
											return fault
										}
										return nil
									}
									calls = 0
								}
								want = fault
							case "old-index-error":
								if operation == "create" && adapter.sqlShared {
									probe.beforeUpdate = func() error { return fault }
								} else {
									probe.afterRead = func(table, key []byte) error {
										if bytes.Equal(table, accountByKeyIDTable) && string(key) == oldID {
											return fault
										}
										return nil
									}
									calls = 0
								}
								want = fault
							case "before-write-cancel":
								probe.beforeUpdate = func() error { cancel(); return nil }
								want = context.Canceled
							case "before-write-error":
								probe.beforeUpdate = func() error { return fault }
								want = fault
							case "after-commit-cancel":
								probe.afterUpdate = func() error { cancel(); return nil }
							case "after-commit-error":
								probe.afterUpdate = func() error { return fault }
								want = fault
							case "after-commit-both":
								probe.afterUpdate = func() error { cancel(); return fault }
								want = fault
							case "missing-reader":
								adapter.db = contextlessStore{owner}
								calls = 0
								want = database.ErrOpNotSupported
							case "missing-updater":
								adapter.db = accountContextReaderOnly{owner}
								calls = 0
								want = database.ErrOpNotSupported
							}
							if operation == "create" {
								err = adapter.CreateAccount(ctx, account)
							} else {
								err = adapter.UpdateAccountKey(ctx, account.ID, oldKey, newKey)
							}
							if scenario == "nil-context" {
								if err == nil {
									t.Fatal("nil context accepted")
								}
							} else if want != nil {
								if !errors.Is(err, want) {
									t.Fatalf("cause lost: got %v want %v", err, want)
								}
							} else if err != nil {
								t.Fatal(err)
							}
							if scenario == "after-commit-both" && !errors.Is(err, context.Canceled) {
								t.Fatalf("cancellation lost: %v", err)
							}
							if probe.writes != calls {
								t.Fatalf("writes=%d want %d; operation repeated or bypassed", probe.writes, calls)
							}
							fresh, err := New(owner)
							if err != nil {
								t.Fatal(err)
							}
							if operation == "create" && !committed {
								if account.ID != "" {
									if _, err := fresh.GetAccount(t.Context(), account.ID); !acme.IsErrNotFound(err) {
										t.Fatalf("uncommitted account exists: %v", err)
									}
								}
								if _, err := fresh.GetAccountByKeyID(t.Context(), oldID); !acme.IsErrNotFound(err) {
									t.Fatalf("uncommitted index exists: %v", err)
								}
							} else {
								selected := oldID
								if operation == "rotate" && committed {
									selected = newID
								}
								got, err := fresh.GetAccountByKeyID(t.Context(), selected)
								if err != nil || got.ID != account.ID {
									t.Fatalf("durable account/index mismatch: %v", err)
								}
								if operation == "rotate" {
									absent := newID
									if committed {
										absent = oldID
									}
									if _, err := raw.Get(accountByKeyIDTable, []byte(absent)); !storage.IsErrNotFound(err) {
										t.Fatalf("unexpected second index: %v", err)
									}
								}
							}
						})
					}
				})
			}
			if store, err := New(owner); err != nil {
				t.Fatal(err)
			} else if store.sqlShared {
				testAccountConflictObservationContext(t, owner)
			}
		})
	}
}

func testAccountConflictObservationContext(t *testing.T, owner storage.DB) {
	t.Helper()
	for _, scenario := range []string{"cancelled", "storage-error"} {
		t.Run("conflict-observation-"+scenario, func(t *testing.T) {
			adapter, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			oldKey, newKey := rolloverInteractionKey(t), rolloverInteractionKey(t)
			account := &acme.Account{
				Status: acme.StatusValid,
				Key:    oldKey,
			}
			if err := adapter.CreateAccount(t.Context(), account); err != nil {
				t.Fatal(err)
			}
			oldID, newID := rolloverInteractionID(t, oldKey), rolloverInteractionID(t, newKey)
			defer func() {
				for _, item := range []struct {
					table []byte
					key   string
				}{
					{
						table: accountTable,
						key:   account.ID,
					},
					{
						table: accountByKeyIDTable,
						key:   oldID,
					},
					{
						table: accountByKeyIDTable,
						key:   newID,
					},
				} {
					if err := owner.Del(item.table, []byte(item.key)); err != nil {
						t.Error("fixture cleanup failed")
					}
				}
			}()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probe := &accountContextProbe{DB: owner}
			adapter.db = probe
			// Introduce a real conflicting row between preflight and transaction.
			probe.beforeUpdate = func() error { return owner.Set(accountByKeyIDTable, []byte(newID), []byte{}) }
			fault := errors.New("conflict observation failed")
			probe.afterRead = func(table, key []byte) error {
				if probe.writes == 1 && bytes.Equal(table, accountByKeyIDTable) && string(key) == newID {
					if scenario == "cancelled" {
						cancel()
						return nil
					}
					return fault
				}
				return nil
			}
			err = adapter.UpdateAccountKey(ctx, account.ID, oldKey, newKey)
			want := fault
			if scenario == "cancelled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || !errors.Is(err, database.ErrCompareFailed) {
				t.Fatalf("conflict/observation causes lost: %v", err)
			}
			if probe.writes != 1 {
				t.Fatalf("conflicting write repeated: %d", probe.writes)
			}
			fresh, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			got, err := fresh.GetAccountByKeyID(t.Context(), oldID)
			if err != nil || got.ID != account.ID {
				t.Fatalf("failed rollover changed account: %v", err)
			}
		})
	}
}
