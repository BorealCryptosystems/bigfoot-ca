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

func TestContextClockedLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "clock.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			updater, ok := store.(database.ContextClockedUpdater)
			if !ok {
				t.Fatal("explicit context clock unavailable")
			}
			exerciseContextTimeWith(t, store, true, updater.UpdateWithClockContext)
			exerciseClockedContenders(t, store)
			if driver == "bbolt" {
				exerciseClockAfterLock(t, store, func() func() {
					return holdClockWriter(t, store)
				})
			}
		})
	}
}

func TestContextClockedShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated clock store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			updater, ok := store.(database.ContextClockedUpdater)
			if !ok {
				t.Fatal("explicit context clock unavailable")
			}
			exerciseContextTimeWith(t, store, true, updater.UpdateWithClockContext)
			exerciseClockedContenders(t, store)
			exerciseClockAfterLock(t, store, func() func() {
				lock, err := testutil.HoldFixtureRecord(t.Context(), backend.Name, backend.DSN,
					"clock_after_lock", []byte("guard"), []byte("original"))
				if err != nil {
					t.Fatal("cannot hold isolated clock row")
				}
				return func() {
					if err := lock.Close(); err != nil {
						t.Error(err)
					}
				}
			})
		})
	}
}

// These are real transactions in one store. Exactly one request consumes the
// record. A native optimistic conflict and a failed compare are both refusals;
// neither is retried and neither may leave a provisional result.
func exerciseClockedContenders(t *testing.T, store nosql.DB) {
	t.Helper()
	table, key := []byte("clock_contenders"), []byte("once")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	}()
	if err := store.Set(table, key, []byte("available")); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	var accepted atomic.Int32
	for i := 0; i < 16; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			tx := new(database.Tx)
			tx.Cmp(table, key, []byte("available"))
			tx.AssertServerTimeWindow(time.Now().Add(-time.Hour), time.Now().Add(time.Hour), time.Minute)
			tx.Set(table, key, []byte("consumed"))
			tx.Get(table, key)
			err := store.(database.ContextClockedUpdater).UpdateWithClockContext(t.Context(), tx)
			if err == nil {
				accepted.Add(1)
				return
			}
			if !errors.Is(err, database.ErrCompareFailed) && !errors.Is(err, database.ErrTransactionConflict) {
				t.Errorf("unexpected contender refusal: %v", err)
			}
			requireNoUpdateOutputs(t, tx)
		}()
	}
	close(start)
	group.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d contenders", accepted.Load())
	}
	got, err := store.Get(table, key)
	if err != nil || !bytes.Equal(got, []byte("consumed")) {
		t.Fatalf("durable result: %v", err)
	}
}

func holdClockWriter(t *testing.T, store nosql.DB) func() {
	t.Helper()
	held, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- store.(database.AtomicStore).Modify(t.Context(),
			database.TransactionLimits{MaxKeyBytes: 255, MaxValueBytes: 1024},
			func(database.WriteTransaction) error {
				close(held)
				<-release
				return nil
			})
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("writer lock unavailable: %v", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			close(release)
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
}

// The transaction starts while a real writer/row lock is held. Its boundary
// expires before release; a clock sampled before waiting would wrongly pass.
// The deadline is fixture synchronization, not an application timeout or SLA.
func exerciseClockAfterLock(t *testing.T, store nosql.DB, hold func() func()) {
	t.Helper()
	table, key := []byte("clock_after_lock"), []byte("guard")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	}()
	if err := store.Set(table, key, []byte("original")); err != nil {
		t.Fatal(err)
	}
	release := hold()
	defer release()
	boundary := time.Now().Add(time.Second)
	tx := new(database.Tx)
	tx.Cmp(table, key, []byte("original"))
	tx.AssertServerTimeWindow(boundary.Add(-time.Hour), boundary, time.Minute)
	tx.Set(table, key, []byte("expired-write"))
	started, done := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		done <- store.(database.ContextClockedUpdater).UpdateWithClockContext(t.Context(), tx)
	}()
	<-started
	select {
	case err := <-done:
		t.Fatalf("transaction escaped held lock: %v", err)
	case <-time.After(time.Until(boundary.Add(20 * time.Millisecond))):
	}
	release()
	if err := <-done; !errors.Is(err, database.ErrTimeConditionFailed) {
		t.Fatalf("post-lock expiry not preserved: %v", err)
	}
	requireNoUpdateOutputs(t, tx)
	got, err := store.Get(table, key)
	if err != nil || !bytes.Equal(got, []byte("original")) {
		t.Fatalf("expired transaction wrote: %v", err)
	}
}

// Check the capability's context contract without entering any native store.
func TestContextClockedCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tx := new(database.Tx)
	tx.Cmp([]byte("clock"), []byte("record"), []byte("value"))
	if err := database.PrepareContextUpdateWithTime(ctx, tx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled clock transaction: %v", err)
	}
}
