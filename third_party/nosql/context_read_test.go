// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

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

func TestContextBoundedLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "read.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextBounded(t, store)
		})
	}
}

func TestContextBoundedShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN, database.WithMaxOpenConns(1))
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseContextBounded(t, store)
			t.Run("pool-wait-cancellation", func(t *testing.T) {
				store, err := nosql.New(backend.Name, backend.DSN,
					database.WithMaxOpenConns(1), database.WithSQLSchemaValidationOnly())
				if err != nil {
					t.Fatal("cannot open service connection")
				}
				t.Cleanup(func() {
					if err := store.Close(); err != nil {
						t.Error("cannot close service connection")
					}
				})
				// Occupy the sole pool connection with the existing native
				// ownership capability. No synthetic storage implementation.
				owner, ok := store.(interface {
					AcquireAuthorityLease([]byte) (database.AuthorityLease, error)
				})
				if !ok {
					t.Fatal("ownership capability unavailable")
				}
				lease, err := owner.AcquireAuthorityLease([]byte("context_read_pool"))
				if err != nil {
					t.Fatal("cannot occupy pool connection")
				}
				t.Cleanup(func() {
					if err := lease.Close(); err != nil {
						t.Error("cannot release pool connection")
					}
				})
				// This injected short deadline is not a performance target.
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				reader := store.(database.ContextBoundedReader)
				value, err := reader.GetBoundedContext(ctx, []byte("context_read"), []byte("key"), 16)
				if value != nil || !errors.Is(err, context.DeadlineExceeded) || nosql.IsErrNotFound(err) {
					t.Fatalf("interrupted pool wait lost cause: %v", err)
				}
				if err := lease.Health(); err != nil {
					t.Fatal("read cancellation destroyed owning session")
				}
				if err := lease.Close(); err != nil {
					t.Fatal("cannot release pool connection")
				}
				value, err = reader.GetBoundedContext(t.Context(), []byte("context_read"), []byte("key"), 16)
				if err != nil || string(value) != "original" {
					t.Fatalf("independent read failed: %v", err)
				}
			})
		})
	}
}

func exerciseContextBounded(t *testing.T, store nosql.DB) {
	t.Helper()
	reader, ok := store.(database.ContextBoundedReader)
	if !ok {
		t.Fatal("bounded context capability absent")
	}
	table, key := []byte("context_read"), []byte("key")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	if err := store.Set(table, key, []byte("original")); err != nil {
		t.Fatal(err)
	}
	t.Run("value-ownership-and-bounds", func(t *testing.T) {
		value, err := reader.GetBoundedContext(t.Context(), table, key, 8)
		if err != nil || !bytes.Equal(value, []byte("original")) {
			t.Fatalf("bounded read failed: %v", err)
		}
		value[0] = 'X'
		stored, err := store.Get(table, key)
		if err != nil || string(stored) != "original" {
			t.Fatalf("read exposed store-owned bytes: %v", err)
		}
		for _, bound := range []int{0, 7, database.MaxBoundedGetValueBytes + 1} {
			value, err := reader.GetBoundedContext(t.Context(), table, key, bound)
			if value != nil || err == nil {
				t.Fatalf("accepted invalid bound %d", bound)
			}
		}
	})
	t.Run("absence-and-empty-value", func(t *testing.T) {
		value, err := reader.GetBoundedContext(t.Context(), table, []byte("missing"), 8)
		if value != nil || !nosql.IsErrNotFound(err) {
			t.Fatalf("missing key: %v", err)
		}
		if err := store.Set(table, []byte("empty"), []byte{}); err != nil {
			t.Fatal(err)
		}
		value, err = reader.GetBoundedContext(t.Context(), table, []byte("empty"), 8)
		if err != nil || len(value) != 0 {
			t.Fatalf("empty value became missing: %v", err)
		}
	})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer release()
	for _, scenario := range []struct {
		name  string
		ctx   context.Context
		cause error
	}{
		{name: "cancelled", ctx: cancelled, cause: context.Canceled},
		{name: "expired", ctx: expired, cause: context.DeadlineExceeded},
		{name: "nil"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			for _, id := range []string{"key", "missing"} {
				value, err := reader.GetBoundedContext(scenario.ctx, table, []byte(id), 8)
				if value != nil || err == nil || nosql.IsErrNotFound(err) ||
					scenario.cause != nil && !errors.Is(err, scenario.cause) {
					t.Fatalf("lost context or returned result: %v", err)
				}
			}
		})
	}
}
