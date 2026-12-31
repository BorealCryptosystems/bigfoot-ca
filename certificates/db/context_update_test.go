// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type contextlessAuthorityStore struct{ nosql.DB }

func TestAuthorityContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := nosql.New(driver, filepath.Join(t.TempDir(), "authority.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			owner := &DB{DB: raw}
			table := []byte("context_authority")
			if err := raw.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			tx := new(database.Tx)
			tx.Set(table, []byte("key"), []byte("value"))
			if err := owner.UpdateContext(t.Context(), tx); err != nil {
				t.Fatal(err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			tx.Operations[0].Value = []byte("cancelled")
			if err := owner.UpdateContext(cancelled, tx); !errors.Is(err, context.Canceled) {
				t.Fatalf("lost context: %v", err)
			}
			clocked := new(database.Tx)
			clocked.AssertBeforeServerTime(time.Now().Add(-time.Hour))
			clocked.Set(table, []byte("key"), []byte("expired"))
			if err := owner.UpdateWithClockContext(t.Context(), clocked); !errors.Is(err, database.ErrTimeConditionFailed) {
				t.Fatalf("missing atomic local clock check: %v", err)
			}
			if err := owner.UpdateContext(t.Context(), clocked); !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("implicit local clock fallback: %v", err)
			}
			owner.DB = contextlessAuthorityStore{raw}
			if err := owner.UpdateWithClockContext(t.Context(), clocked); !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("missing clock capability bypassed: %v", err)
			}
			if err := owner.UpdateContext(t.Context(), tx); !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("missing capability bypassed: %v", err)
			}
			value, err := raw.Get(table, []byte("key"))
			if err != nil || !bytes.Equal(value, []byte("value")) {
				t.Fatalf("failed write changed data: %v", err)
			}
		})
	}
}

func TestAuthorityContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			for _, mode := range []string{"authority", "admin"} {
				t.Run(mode, func(t *testing.T) {
					raw, err := nosql.New(backend.Name, backend.DSN)
					if err != nil {
						t.Fatal("cannot open isolated store")
					}
					owner := &DB{DB: raw, sqlSchemaValidationOnly: true}
					t.Cleanup(func() {
						if err := owner.Close(); err != nil {
							t.Error("cannot close authority")
						}
					})
					table := []byte("authority_context_" + mode)
					if err := raw.CreateTable(table); err != nil {
						t.Fatal(err)
					}
					key, expected := []byte("role"), []byte("expected")
					if err := raw.Set(table, key, expected); err != nil {
						t.Fatal(err)
					}
					if err := raw.Close(); err != nil {
						t.Fatal("cannot close bootstrap store")
					}
					raw, err = nosql.New(backend.Name, backend.DSN, nosql.WithSQLSchemaValidationOnly())
					if err != nil {
						t.Fatal("cannot open configured service store")
					}
					owner.DB = raw
					if mode == "admin" {
						if err := owner.AcquireSQLAdminLease(table, table, key, expected); err != nil {
							t.Fatal(err)
						}
					} else {
						provider, ok := raw.(interface {
							AcquireAuthorityLease([]byte) (database.AuthorityLease, error)
						})
						if !ok {
							t.Fatal("existing session capability absent")
						}
						lease, err := provider.AcquireAuthorityLease(table)
						if err != nil {
							t.Fatal(err)
						}
						if err := owner.EnableSQLAuthorityFence(lease, table, key, expected); err != nil {
							t.Fatal(errors.Join(err, lease.Close()))
						}
					}
					testFencedContextOutputs(t, owner, table, key, expected)
					tx := new(database.Tx)
					now := time.Now()
					tx.AssertBeforeServerTime(now.Add(time.Hour))
					tx.AssertAtOrAfterServerTime(now.Add(-time.Hour))
					tx.AssertServerTimeWindow(now.Add(-time.Hour), now.Add(time.Hour), time.Minute)
					tx.Set(table, []byte("result"), []byte("one"))
					if err := owner.UpdateContext(t.Context(), tx); err != nil {
						t.Fatal(err)
					}
					rejected := new(database.Tx)
					rejected.Set(table, []byte("result"), []byte("invalid"))
					rejected.AssertBeforeServerTime(now.Add(-time.Hour))
					if err := owner.UpdateContext(t.Context(), rejected); !errors.Is(err, database.ErrTimeConditionFailed) {
						t.Fatalf("owning session lost time predicate: %v", err)
					}
					value, err := raw.Get(table, []byte("result"))
					if err != nil || !bytes.Equal(value, []byte("one")) {
						t.Fatalf("rejected predicate committed: %v", err)
					}
					cancelled, cancel := context.WithCancel(t.Context())
					cancel()
					tx.Operations[len(tx.Operations)-1].Value = []byte("two")
					if err := owner.UpdateContext(cancelled, tx); !errors.Is(err, context.Canceled) {
						t.Fatalf("lost cancellation: %v", err)
					}
					if err := raw.Set(table, key, []byte("foreign")); err != nil {
						t.Fatal(err)
					}
					if err := owner.UpdateContext(t.Context(), tx); !errors.Is(err, database.ErrCompareFailed) {
						t.Fatalf("authority check bypassed: %v", err)
					}
					if err := raw.Set(table, key, expected); err != nil {
						t.Fatal(err)
					}
					if mode == "admin" {
						owner.BlockSQLAdmin()
						if err := owner.UpdateWithClockContext(t.Context(), tx); err == nil {
							t.Fatal("blocked administration accepted a timed write")
						}
						if err := owner.UpdateContext(t.Context(), tx); err == nil {
							t.Fatal("blocked administration accepted write")
						}
						owner.adminBlocked.Store(false)
					}
					lock, err := testutil.HoldFixtureRecord(t.Context(), backend.Name, backend.DSN, string(table), []byte("result"), []byte("one"))
					if err != nil {
						t.Fatal("cannot hold row")
					}
					ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
					released := make(chan error, 1)
					go func() {
						<-ctx.Done()
						released <- lock.Close()
					}()
					err = owner.UpdateContext(ctx, tx)
					stop()
					releaseErr := <-released
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("pinned request lost deadline: %v", err)
					}
					if releaseErr != nil {
						t.Fatal("cannot release fixture")
					}
					got, err := raw.Get(table, []byte("result"))
					if err != nil || !bytes.Equal(got, []byte("one")) {
						t.Fatalf("cancelled pinned write committed: %v", err)
					}
					// Cancellation must not turn the owning session into an
					// unavailable authority for unrelated subsequent requests.
					if err := owner.UpdateContext(t.Context(), tx); err != nil {
						t.Fatalf("owning session unusable after cancellation: %v", err)
					}
					if err := owner.ReleaseSQLAuthorityFence(); err != nil {
						t.Fatal(err)
					}
					tx.Operations[len(tx.Operations)-1].Value = []byte("must_not_fallback")
					if err := owner.UpdateContext(t.Context(), tx); err == nil {
						t.Fatal("closed session fell back to pool")
					}
					got, err = raw.Get(table, []byte("result"))
					if err != nil || !bytes.Equal(got, []byte("two")) {
						t.Fatalf("closed session changed record: %v", err)
					}
				})
			}
		})
	}
}

func testFencedContextOutputs(t *testing.T, owner *DB, table, key, expected []byte) {
	t.Helper()
	for _, clocked := range []bool{false, true} {
		init, write := owner.InitializeContext, owner.UpdateContext
		if clocked {
			init, write = owner.InitializeWithClockContext, owner.UpdateWithClockContext
		}
		now := time.Now()
		bootstrap := new(database.Tx)
		bootstrap.CreateTable(table)
		bootstrap.Cmp(table, key, expected)
		if clocked {
			bootstrap.AssertServerTimeWindow(now.Add(-time.Hour), now.Add(time.Hour), time.Minute)
		}
		bootstrap.Set(table, key, []byte("foreign"))
		if err := init(t.Context(), bootstrap); !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatalf("fenced bootstrap accepted or wrong error: %v", err)
		}
		data := []byte("context-output")
		tx := new(database.Tx)
		if clocked {
			tx.AssertServerTimeWindow(now.Add(-time.Hour), now.Add(time.Hour), time.Minute)
		}
		tx.Get(table, key)
		tx.Cas(table, data, []byte("value"))
		get, cas := tx.Operations[len(tx.Operations)-2], tx.Operations[len(tx.Operations)-1]
		tx.Cmp(table, key, []byte("different"))
		if err := write(t.Context(), tx); !errors.Is(err, database.ErrCompareFailed) {
			t.Fatalf("late comparison returned %v", err)
		}
		if get.Result != nil || cas.Result != nil || cas.Swapped {
			t.Fatal("uncommitted outputs escaped")
		}
		tx.Operations = tx.Operations[:len(tx.Operations)-1]
		if err := write(t.Context(), tx); err != nil || !bytes.Equal(get.Result, expected) || !cas.Swapped {
			t.Fatalf("owner did not propagate committed outputs: %v", err)
		}
		tx.Del(table, data)
		if err := write(t.Context(), tx); err != nil || cas.Swapped {
			t.Fatalf("stale comparison propagated success: %v", err)
		}
		if clocked {
			tx.AssertBeforeServerTime(now.Add(-time.Hour))
			if err := write(t.Context(), tx); !errors.Is(err, database.ErrTimeConditionFailed) || get.Result != nil || cas.Swapped {
				t.Fatalf("failed clock exposed results: %v", err)
			}
		}
	}
}
