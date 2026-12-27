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

func TestContextGetLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "get.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextGet(t, store)
		})
	}
}

func TestContextGetShared(t *testing.T) {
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
			exerciseContextGet(t, store)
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
				lease, err := owner.AcquireAuthorityLease([]byte("context_get_pool"))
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
				reader := store.(database.ContextReader)
				value, err := reader.GetContext(ctx, []byte("context_get"), []byte("key"))
				if value != nil || !errors.Is(err, context.DeadlineExceeded) || nosql.IsErrNotFound(err) {
					t.Fatalf("interrupted pool wait lost cause: %v", err)
				}
				if err := lease.Health(); err != nil {
					t.Fatal("read cancellation destroyed owning session")
				}
				if err := lease.Close(); err != nil {
					t.Fatal("cannot release pool connection")
				}
				value, err = reader.GetContext(t.Context(), []byte("context_get"), []byte("key"))
				if err != nil || string(value) != "original" {
					t.Fatalf("independent read failed: %v", err)
				}
			})
		})
	}
}

func exerciseContextGet(t *testing.T, store nosql.DB) {
	t.Helper()
	reader, ok := store.(database.ContextReader)
	if !ok {
		t.Fatal("context reader is unavailable")
	}
	table := []byte("context_get")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	key := []byte("key")
	if err := store.Set(table, key, []byte("original")); err != nil {
		t.Fatal(err)
	}
	t.Run("value-and-ownership", func(t *testing.T) {
		value, err := database.ReadContext(t.Context(), store, table, key)
		if err != nil || !bytes.Equal(value, []byte("original")) {
			t.Fatalf("read differs: %v", err)
		}
		value[0] = 'X'
		value, err = store.Get(table, key)
		if err != nil || string(value) != "original" {
			t.Fatalf("read exposed stored bytes: %v", err)
		}
	})
	t.Run("empty-value", func(t *testing.T) {
		empty := []byte("empty")
		if err := store.Set(table, empty, []byte{}); err != nil {
			t.Fatal(err)
		}
		if value, err := reader.GetContext(t.Context(), table, empty); err != nil || len(value) != 0 {
			t.Fatalf("empty value differs: %v", err)
		}
	})
	t.Run("missing-key", func(t *testing.T) {
		value, err := reader.GetContext(t.Context(), table, []byte("missing"))
		if value != nil || !nosql.IsErrNotFound(err) {
			t.Fatalf("missing key differs: %v", err)
		}
	})
	t.Run("missing-table", func(t *testing.T) {
		if value, err := reader.GetContext(t.Context(), []byte("absent_context_get"), key); value != nil || err == nil {
			t.Fatal("missing table produced a value")
		}
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer release()
	for _, ctx := range []context.Context{canceled, expired} {
		value, err := reader.GetContext(ctx, table, key)
		if value != nil || !errors.Is(err, ctx.Err()) || nosql.IsErrNotFound(err) {
			t.Fatalf("read cancellation lost: %v", err)
		}
	}
	if value, err := reader.GetContext(nil, table, key); value != nil || err == nil {
		t.Fatal("missing context accepted")
	}
	t.Run("missing-capability", func(t *testing.T) {
		view := struct{ database.DB }{store}
		if value, err := database.ReadContext(t.Context(), view, table, key); value != nil || !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatalf("context-free fallback accepted: %v", err)
		}
	})
}
