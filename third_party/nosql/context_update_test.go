// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestContextUpdateLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "context.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextUpdate(t, store)
		})
	}
}

func TestContextUpdateShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseContextUpdate(t, store)
			t.Run("blocked-write-cancellation", func(t *testing.T) {
				table, key, original := []byte("context_update_lock"), []byte("key"), []byte("original")
				if err := store.CreateTable(table); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := store.DeleteTable(table); err != nil {
						t.Error(err)
					}
				})
				if err := store.Set(table, key, original); err != nil {
					t.Fatal(err)
				}
				lock, err := testutil.HoldFixtureRecord(t.Context(), backend.Name, backend.DSN, string(table), key, original)
				if err != nil {
					t.Fatal("cannot hold actual row lock")
				}
				t.Cleanup(func() {
					if err := lock.Close(); err != nil {
						t.Error("cannot release fixture lock")
					}
				})
				// A deliberately short request deadline exercises cancellation
				// while the real server holds the conflicting row; not an SLA.
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				batch := new(database.Tx)
				batch.Get(table, key)
				batch.Del(table, key)
				err = store.(database.ContextUpdater).UpdateContext(ctx, batch)
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("lost deadline cause: %v", err)
				}
				requireNoUpdateOutputs(t, batch)
				if err := lock.Close(); err != nil {
					t.Fatal("cannot release fixture lock")
				}
				value, err := store.Get(table, key)
				if err != nil || !bytes.Equal(value, original) {
					t.Fatalf("cancelled write changed row: %v", err)
				}
				// The next independent transaction is allowed; no process or
				// resource reservation survives the failed operation.
				if err := store.(database.ContextUpdater).UpdateContext(t.Context(), batch); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func requireNoUpdateOutputs(t *testing.T, batch *database.Tx) {
	t.Helper()
	if batch == nil {
		return
	}
	for _, op := range batch.Operations {
		if op != nil && (op.Result != nil || op.Swapped) {
			t.Fatal("failed transaction exposed provisional output")
		}
	}
}

func exerciseContextUpdate(t *testing.T, store nosql.DB) {
	t.Helper()
	updater, ok := store.(database.ContextUpdater)
	if !ok {
		t.Fatal("context transaction capability absent")
	}
	table := []byte("context_update_contract")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	t.Run("data-and-comparison", func(t *testing.T) {
		tx := new(database.Tx)
		tx.Set(table, []byte("value"), []byte("one"))
		tx.Get(table, []byte("value"))
		if err := updater.UpdateContext(t.Context(), tx); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tx.Operations[1].Result, []byte("one")) {
			t.Fatal("read result missing")
		}
		tx = new(database.Tx)
		tx.Cas(table, []byte("value"), []byte("two"))
		tx.Operations[0].CmpValue = []byte("one")
		if err := updater.UpdateContext(t.Context(), tx); err != nil || !tx.Operations[0].Swapped {
			t.Fatalf("matching comparison failed: %v", err)
		}
		tx.Operations[0].Value = []byte("three")
		if err := updater.UpdateContext(t.Context(), tx); err != nil || tx.Operations[0].Swapped {
			t.Fatalf("mismatched comparison succeeded: %v", err)
		}
		got, err := store.Get(table, []byte("value"))
		if err != nil || !bytes.Equal(got, []byte("two")) {
			t.Fatalf("comparison changed wrong value: %v", err)
		}
	})
	t.Run("absent-and-empty-comparison", func(t *testing.T) {
		key := []byte("compare_absence")
		tx := new(database.Tx)
		tx.Cas(table, key, []byte{})
		if err := updater.UpdateContext(t.Context(), tx); err != nil || !tx.Operations[0].Swapped {
			t.Fatalf("absent insert failed: %v", err)
		}
		tx.Operations[0].Value = []byte("must_not_replace")
		if err := updater.UpdateContext(t.Context(), tx); err != nil || tx.Operations[0].Swapped {
			t.Fatalf("absent comparison matched present empty value: %v", err)
		}
		tx.Operations[0].CmpValue = []byte{}
		tx.Operations[0].Value = []byte("replaced")
		if err := updater.UpdateContext(t.Context(), tx); err != nil || !tx.Operations[0].Swapped {
			t.Fatalf("present empty comparison failed: %v", err)
		}
		value, err := store.Get(table, key)
		if err != nil || !bytes.Equal(value, []byte("replaced")) {
			t.Fatalf("stored comparison result: %v", err)
		}
	})
	t.Run("atomic-rollback", func(t *testing.T) {
		tx := new(database.Tx)
		tx.Set(table, []byte("rolled_back"), []byte("value"))
		tx.Get(table, []byte("rolled_back"))
		tx.Cmp(table, []byte("missing"), []byte("expected"))
		err := updater.UpdateContext(t.Context(), tx)
		if !errors.Is(err, database.ErrCompareFailed) {
			t.Fatalf("comparison cause lost: %v", err)
		}
		requireNoUpdateOutputs(t, tx)
		if _, err := store.Get(table, []byte("rolled_back")); !nosql.IsErrNotFound(err) {
			t.Fatalf("partial write persisted: %v", err)
		}
	})
	t.Run("cancelled-and-expired", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		expired, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer expire()
		for _, ctx := range []context.Context{cancelled, expired} {
			tx := new(database.Tx)
			tx.Set(table, []byte("cancelled"), []byte("value"))
			tx.Operations[0].Result, tx.Operations[0].Swapped = []byte("stale"), true
			if err := updater.UpdateContext(ctx, tx); !errors.Is(err, ctx.Err()) {
				t.Fatalf("context cause lost: %v", err)
			}
			requireNoUpdateOutputs(t, tx)
			if _, err := store.Get(table, []byte("cancelled")); !nosql.IsErrNotFound(err) {
				t.Fatalf("cancelled request wrote data: %v", err)
			}
		}
	})
	t.Run("invalid-batches", func(t *testing.T) {
		if err := updater.UpdateContext(nil, new(database.Tx)); !errors.Is(err, database.ErrInvalidTransaction) {
			t.Fatalf("nil context: %v", err)
		}
		for _, tx := range []*database.Tx{nil, {}, {Operations: []*database.TxEntry{nil}}} {
			if err := updater.UpdateContext(t.Context(), tx); !errors.Is(err, database.ErrInvalidTransaction) {
				t.Fatalf("invalid batch: %v", err)
			}
		}
		for _, command := range []database.TxCmd{database.CreateTable, database.DeleteTable, database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow, 999} {
			tx := new(database.Tx)
			tx.Set(table, []byte("before_invalid"), []byte("value"))
			tx.Operations = append(tx.Operations, &database.TxEntry{Cmd: command, Bucket: table})
			if err := updater.UpdateContext(t.Context(), tx); !errors.Is(err, database.ErrOpNotSupported) {
				t.Fatalf("unsupported command: %v", err)
			}
			requireNoUpdateOutputs(t, tx)
			if _, err := store.Get(table, []byte("before_invalid")); !nosql.IsErrNotFound(err) {
				t.Fatalf("validation wrote data: %v", err)
			}
		}
	})
	t.Run("single-consumption", func(t *testing.T) {
		key := []byte("consume_once")
		if err := store.Set(table, key, []byte("nonce")); err != nil {
			t.Fatal(err)
		}
		var successes atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				tx := new(database.Tx)
				tx.Get(table, key)
				tx.Del(table, key)
				err := updater.UpdateContext(t.Context(), tx)
				if err == nil {
					successes.Add(1)
				} else {
					requireNoUpdateOutputs(t, tx)
					if !nosql.IsErrNotFound(err) && !errors.Is(err, database.ErrTransactionConflict) {
						t.Errorf("unexpected consumption diagnostic: %v", err)
					}
				}
			})
		}
		wg.Wait()
		if successes.Load() != 1 {
			t.Fatalf("consumed %d times", successes.Load())
		}
	})
}

// TestContextUpdateBlockedLocal verifies a cancelled request does not write
// after the native writer lock becomes available. Local lock acquisition itself
// is not interruptible; the test explicitly releases the other transaction.
func TestContextUpdateBlockedLocal(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "blocked.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	table := []byte("blocked_context")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unlock()
	held := make(chan struct{})
	holder := make(chan error, 1)
	go func() {
		holder <- store.(database.AtomicStore).Modify(t.Context(),
			database.TransactionLimits{MaxKeyBytes: 255, MaxValueBytes: 1024},
			func(database.WriteTransaction) error {
				close(held)
				<-release
				return nil
			})
	}()
	select {
	case <-held:
	case err := <-holder:
		t.Fatalf("writer did not start: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tx := new(database.Tx)
	tx.Set(table, []byte("cancelled"), []byte("value"))
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- store.(database.ContextUpdater).UpdateContext(ctx, tx)
	}()
	<-started
	// The writer lock is already held. This observation is synchronization,
	// not a performance threshold or a promise of interruptible native waits.
	select {
	case err := <-done:
		t.Fatalf("transaction escaped the real writer lock: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	unlock()
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	requireNoUpdateOutputs(t, tx)
	if _, err := store.Get(table, []byte("cancelled")); !nosql.IsErrNotFound(err) {
		t.Fatalf("cancelled transaction committed: %v", err)
	}
}
