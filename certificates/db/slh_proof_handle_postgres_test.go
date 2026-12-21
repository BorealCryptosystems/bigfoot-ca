//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

// This test requires a real isolated PostgreSQL database shared by two
// independent proof database handles.
func TestPostgreSQLSLHProofHandleTwoInstances(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_TEST_SLH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("BIGFOOT_TEST_SLH_POSTGRES_DSN is absent")
	}
	open := func() *DB {
		t.Helper()
		value, err := New(&Config{Type: "postgresql", DataSource: dsn})
		if err != nil {
			t.Fatal("opening PostgreSQL handle database failed")
		}
		store := value.(*DB)
		if _, err := store.EnablePostgreSQLSLHProofCertificateIndex(dsn, ""); err != nil {
			_ = store.Shutdown()
			t.Fatalf("enabling PostgreSQL SLH-DSA index failed: %v", err)
		}
		if err := store.EnableSLHProofHandles(); err != nil {
			_ = store.Shutdown()
			t.Fatalf("enabling PostgreSQL handle table failed: %v", err)
		}
		return store
	}
	first := open()
	t.Cleanup(func() {
		if err := first.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	second := open()
	t.Cleanup(func() {
		if err := second.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	record := testSLHProofHandleRecord(t)
	handle, err := first.CreateSLHProofHandle(context.Background(), record)
	if err != nil {
		t.Fatal(err)
	}
	looked, err := second.LookupSLHProofHandle(context.Background(),
		handle, 4096)
	if err != nil || looked.AdminID != record.AdminID {
		t.Fatalf("second instance cannot resolve handle: %v", err)
	}
	const workers = 32
	var accepted atomic.Int32
	var refused atomic.Int32
	var failed atomic.Int32
	var group sync.WaitGroup
	for index := range workers {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			store := first
			if index%2 != 0 {
				store = second
			}
			ok, err := store.ConsumeSLHProofHandle(context.Background(),
				handle, looked)
			if err != nil {
				failed.Add(1)
			} else if ok {
				accepted.Add(1)
			} else {
				refused.Add(1)
			}
		}(index)
	}
	group.Wait()
	if accepted.Load() != 1 || refused.Load() != workers-1 ||
		failed.Load() != 0 {
		t.Fatalf("PostgreSQL handle race accepted=%d refused=%d failed=%d",
			accepted.Load(), refused.Load(), failed.Load())
	}
	if _, err := second.LookupSLHProofHandle(context.Background(),
		handle, 4096); err == nil {
		t.Fatal("consumed handle resolved after second-instance lookup")
	}
}
