// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type classicBarrierCommitLost struct {
	nosql.DB
}

func (store *classicBarrierCommitLost) GetBounded(bucket, key []byte,
	maxValueBytes int,
) ([]byte, error) {
	return store.DB.(boundedPointGetter).GetBounded(bucket, key, maxValueBytes)
}

// Preserve the real reader capabilities: only the commit acknowledgement is lost.
func (store *classicBarrierCommitLost) GetBoundedContext(ctx context.Context,
	bucket, key []byte, maxValueBytes int,
) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, maxValueBytes)
}

func (store *classicBarrierCommitLost) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	return store.DB.(boundedStorePager).ListPage(bucket, after,
		limit, maxValueBytes)
}

func (store *classicBarrierCommitLost) Update(tx *database.Tx) error {
	if err := store.DB.Update(tx); err != nil {
		return err
	}
	return errors.New("commit response lost")
}

// Interrupt a bounded read on a real NoSQL store, without replacing its
// transaction implementation. Count submissions even when the reply is lost.
type interruptedRetirement struct {
	nosql.DB
	readError error
	failures  int
	reads     int
	writes    int
	loseReply bool
}

func (s *interruptedRetirement) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	if bytes.Equal(bucket, classicFinalizationBarrierTable) {
		s.reads++
		if s.reads <= s.failures {
			return nil, s.readError
		}
	}
	return s.DB.(boundedPointGetter).GetBounded(bucket, key, limit)
}

func (s *interruptedRetirement) Update(tx *database.Tx) error {
	s.writes++
	if err := s.DB.Update(tx); err != nil {
		return err
	}
	if s.loseReply {
		return io.EOF
	}
	return nil
}

func TestClassicSQLBarrierRetirementInterruption(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readError error
		failures  int
		loseReply bool
		reads     int
		writes    int
	}{
		{"closed", io.EOF, 1, false, 2, 1},
		{"truncated", io.ErrUnexpectedEOF, 1, false, 2, 1},
		{"persistent", io.EOF, 2, false, 2, 0},
		{"unrelated", database.ErrNotFound, 1, false, 1, 0},
		{"timeout", errors.Join(io.EOF, context.DeadlineExceeded), 1, false, 1, 0},
		{"cancelled", errors.Join(io.EOF, context.Canceled), 1, false, 1, 0},
		{"lost-commit", nil, 0, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newClassicBarrierTestDB(t)
			token, err := db.RegisterClassicSQLFinalizer(t.Context(), "operator")
			if err != nil {
				t.Fatal(err)
			}
			store := &interruptedRetirement{
				DB:        db.db,
				readError: tc.readError,
				failures:  tc.failures,
				loseReply: tc.loseReply,
			}
			db.db = store
			err = db.UnregisterClassicSQLFinalizer(t.Context(), token)
			db.db = store.DB
			if tc.loseReply && !errors.Is(err, io.EOF) {
				t.Fatalf("missing uncertain commit: %v", err)
			}
			wantSuccess := tc.writes == 1 && !tc.loseReply
			if (err == nil) != wantSuccess || store.reads != tc.reads || store.writes != tc.writes {
				t.Fatalf("reads=%d writes=%d err=%v", store.reads, store.writes, err)
			}
			state, _, err := db.readClassicSQLState()
			if err != nil || int(state.OwnerCount) != 1-tc.writes {
				t.Fatalf("durable owner count=%d err=%v", state.OwnerCount, err)
			}
		})
	}
}

func newClassicBarrierTestDB(t *testing.T) *DB {
	t.Helper()
	db := newEABAccountTestDB(t)
	db.sqlShared = true
	if err := db.InitializeClassicSQLBarrier(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestClassicSQLBarrierOwnerAndMaintenance(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	first, err := db.RegisterClassicSQLFinalizer(ctx, "ca-a")
	if err != nil {
		t.Fatal(err)
	}
	_, ownerRaw, err := db.readClassicSQLOwner(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	nonceJSON, err := json.Marshal(first.Nonce)
	if err != nil || bytes.Contains(ownerRaw, nonceJSON) {
		t.Fatal("raw owner nonce was persisted")
	}
	second, err := db.RegisterClassicSQLFinalizer(ctx, "ca-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.acquireClassicSQLMaintenance(ctx); err == nil {
		t.Fatal("maintenance acquired while signers are registered")
	}
	reloaded, err := db.ReloadClassicSQLFinalizer(ctx, first)
	if err != nil || reloaded.Generation == first.Generation ||
		reloaded.Nonce == first.Nonce {
		t.Fatalf("owner capability was not rotated: %v", err)
	}
	if err := db.UnregisterClassicSQLFinalizer(ctx, first); err == nil {
		t.Fatal("stale owner capability retired a reloaded process")
	}
	if err := db.UnregisterClassicSQLFinalizer(ctx, reloaded); err != nil {
		t.Fatal(err)
	}
	if err := db.UnregisterClassicSQLFinalizer(ctx, second); err != nil {
		t.Fatal(err)
	}
	maintenance, err := db.acquireClassicSQLMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, barrierRaw, err := db.readClassicSQLState()
	if err != nil {
		t.Fatal(err)
	}
	maintenanceJSON, err := json.Marshal(maintenance.Nonce)
	if err != nil || bytes.Contains(barrierRaw, maintenanceJSON) {
		t.Fatal("raw maintenance nonce was persisted")
	}
	if _, err := db.RegisterClassicSQLFinalizer(ctx, "late-ca"); err == nil {
		t.Fatal("CA started during maintenance")
	}
	if err := db.db.CreateTable([]byte("checked")); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set([]byte("checked"), []byte("marker"),
		[]byte("complete")); err != nil {
		t.Fatal(err)
	}
	if err := db.releaseClassicSQLMaintenance(ctx, maintenance,
		[]byte("checked"), []byte("marker"), []byte("wrong")); err == nil {
		t.Fatal("maintenance released without the checked durable marker")
	}
	if _, err := db.RegisterClassicSQLFinalizer(ctx, "still-blocked"); err == nil {
		t.Fatal("failed release cleared maintenance mode")
	}
	if err := db.releaseClassicSQLMaintenance(ctx, maintenance,
		[]byte("checked"), []byte("marker"), []byte("complete")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RegisterClassicSQLFinalizer(ctx, "next-ca"); err != nil {
		t.Fatalf("CA remained blocked after explicit release: %v", err)
	}
}

func TestClassicSQLBarrierRegisterMaintenanceRace(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var owner ClassicSQLFinalizerOwner
	var ownerErr, maintenanceErr error
	var maintenance ClassicSQLMaintenance
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		owner, ownerErr = db.RegisterClassicSQLFinalizer(ctx, "racing-ca")
	}()
	go func() {
		defer wg.Done()
		<-start
		maintenance, maintenanceErr = db.acquireClassicSQLMaintenance(ctx)
	}()
	close(start)
	wg.Wait()
	if (ownerErr == nil) == (maintenanceErr == nil) {
		t.Fatalf("register and maintenance both won or lost: owner=%v maintenance=%v",
			ownerErr, maintenanceErr)
	}
	state, _, err := db.readClassicSQLState()
	if err != nil {
		t.Fatal(err)
	}
	if ownerErr == nil {
		if state.Mode != "normal" || state.OwnerCount != 1 ||
			owner.ID == "" {
			t.Fatal("registered owner and barrier diverged")
		}
	} else if state.Mode != "maintenance" || state.OwnerCount != 0 ||
		maintenance.Generation != state.Generation {
		t.Fatal("maintenance and barrier diverged")
	}
}

func TestClassicSQLBarrierRejectsCorruptState(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	if err := db.db.Set(classicFinalizationOwnerTable,
		[]byte(strings.Repeat("a", idLen)), []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.acquireClassicSQLMaintenance(ctx); err == nil {
		t.Fatal("owner inventory disagreed with zero count")
	}
	if err := db.db.Del(classicFinalizationOwnerTable,
		[]byte(strings.Repeat("a", idLen))); err != nil {
		t.Fatal(err)
	}
	state, _, err := db.readClassicSQLState()
	if err != nil {
		t.Fatal(err)
	}
	state.Generation = 0
	invalid, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, invalid); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RegisterClassicSQLFinalizer(ctx, "ca"); err == nil {
		t.Fatal("invalid generation allowed CA startup")
	}
	oversized := make([]byte, classicBarrierRecordLimit+1)
	if err := db.db.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, oversized); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckClassicSQLBarrier(ctx); err == nil {
		t.Fatal("oversized barrier was materialized as valid")
	}
	if _, err := db.acquireClassicSQLMaintenance(ctx); err == nil ||
		errors.Is(err, context.Canceled) {
		t.Fatal("oversized barrier allowed maintenance")
	}
}

func TestClassicSQLBarrierLostCommitKeepsStartupClosed(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	underlying := db.db
	db.db = &classicBarrierCommitLost{DB: underlying}
	if _, err := db.RegisterClassicSQLFinalizer(ctx, "ca-a"); err == nil ||
		!strings.Contains(err.Error(), "uncertain") {
		t.Fatalf("lost commit response was treated as startup: %v", err)
	}
	db.db = underlying
	state, _, err := db.readClassicSQLState()
	if err != nil || state.OwnerCount != 1 {
		t.Fatalf("committed owner was lost: count=%d err=%v",
			state.OwnerCount, err)
	}
	if _, err := db.acquireClassicSQLMaintenance(ctx); err == nil {
		t.Fatal("orphaned owner allowed maintenance")
	}
}

func TestClassicSQLBarrierRejectsUnsafeOwnerLabels(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	for _, label := range []string{"", "ca\nforged", "ca/other", strings.Repeat("a", 129)} {
		if _, err := db.RegisterClassicSQLFinalizer(ctx, label); err == nil {
			t.Fatalf("unsafe owner label %q was accepted", label)
		}
	}
	state, _, err := db.readClassicSQLState()
	if err != nil || state.OwnerCount != 0 || state.Generation != 1 {
		t.Fatalf("rejected labels mutated the barrier: %+v, %v", state, err)
	}
}
