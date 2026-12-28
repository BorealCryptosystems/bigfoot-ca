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

func TestContextListLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "list.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextList(t, store)
		})
	}
}

func TestContextListShared(t *testing.T) {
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
			exerciseContextList(t, store)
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
				owner := store.(interface {
					AcquireAuthorityLease([]byte) (database.AuthorityLease, error)
				})
				lease, err := owner.AcquireAuthorityLease([]byte("context_list_pool"))
				if err != nil {
					t.Fatal("cannot occupy pool connection")
				}
				t.Cleanup(func() {
					if err := lease.Close(); err != nil {
						t.Error("cannot release pool connection")
					}
				})
				// Inject a deadline into a real pool wait; this is not a latency target.
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				reader := store.(database.ContextLister)
				page, err := reader.ListContext(ctx, []byte("context_list"))
				if page != nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("pool cancellation lost: %v", err)
				}
				if err := lease.Health(); err != nil {
					t.Fatal("page cancellation destroyed owning session")
				}
				if err := lease.Close(); err != nil {
					t.Fatal("cannot release pool connection")
				}
				page, err = reader.ListContext(t.Context(), []byte("context_list"))
				if err != nil || len(page) != 3 {
					t.Fatalf("independent page failed: %v", err)
				}
			})
		})
	}
}

func exerciseContextList(t *testing.T, store nosql.DB) {
	t.Helper()
	reader, ok := store.(database.ContextLister)
	if !ok {
		t.Fatal("list context capability absent")
	}
	table := []byte("context_list")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	if entries, err := reader.ListContext(t.Context(), table); err != nil || len(entries) != 0 {
		t.Fatalf("empty table differs: %v", err)
	}
	keys := [][]byte{
		[]byte("a"),
		[]byte("quoted'key"),
		{0, 255},
	}
	for _, key := range keys {
		if err := store.Set(table, key, []byte("original")); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("contents-and-ownership", func(t *testing.T) {
		entries, err := database.ReadListContext(t.Context(), store, table)
		if err != nil || len(entries) != len(keys) {
			t.Fatalf("list differs: %v", err)
		}
		seen := make(map[string]bool)
		for _, entry := range entries {
			if entry == nil || !bytes.Equal(entry.Bucket, table) || string(entry.Value) != "original" || seen[string(entry.Key)] {
				t.Fatal("invalid or duplicate entry")
			}
			seen[string(entry.Key)] = true
			key := bytes.Clone(entry.Key)
			entry.Key[0] ^= 1
			entry.Value[0] = 'X'
			value, err := store.Get(table, key)
			if err != nil || string(value) != "original" {
				t.Fatal("list exposed stored bytes")
			}
		}
		for _, key := range keys {
			if !seen[string(key)] {
				t.Fatal("list omitted a key")
			}
		}
		entries, err = store.List(table)
		if err != nil || len(entries) != len(keys) {
			t.Fatalf("legacy list changed: %v", err)
		}
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer release()
	for _, item := range []struct {
		name  string
		ctx   context.Context
		cause error
	}{
		{
			name:  "canceled",
			ctx:   canceled,
			cause: context.Canceled,
		},
		{
			name:  "expired",
			ctx:   expired,
			cause: context.DeadlineExceeded,
		},
		{name: "nil"},
	} {
		t.Run(item.name, func(t *testing.T) {
			entries, err := reader.ListContext(item.ctx, table)
			if entries != nil || err == nil || item.cause != nil && !errors.Is(err, item.cause) {
				t.Fatalf("list cancellation lost: %v", err)
			}
		})
	}
	t.Run("missing-table", func(t *testing.T) {
		entries, err := reader.ListContext(t.Context(), []byte("absent_context_list"))
		if entries != nil || !nosql.IsErrNotFound(err) {
			t.Fatalf("missing table changed: %v", err)
		}
	})
	t.Run("missing-capability", func(t *testing.T) {
		view := struct{ database.DB }{store}
		entries, err := database.ReadListContext(t.Context(), view, table)
		if entries != nil || !errors.Is(err, database.ErrOpNotSupported) {
			t.Fatalf("context-free fallback accepted: %v", err)
		}
	})
}
