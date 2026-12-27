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

func TestContextPageLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "page.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextPage(t, store)
		})
	}
}

func TestContextPageShared(t *testing.T) {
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
			exerciseContextPage(t, store)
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
				lease, err := owner.AcquireAuthorityLease([]byte("context_page_pool"))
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
				reader := store.(database.ContextPager)
				page, err := reader.ListPageContext(ctx, []byte("context_page"), nil, 2, 8)
				if page != nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("pool cancellation lost: %v", err)
				}
				if err := lease.Health(); err != nil {
					t.Fatal("page cancellation destroyed owning session")
				}
				if err := lease.Close(); err != nil {
					t.Fatal("cannot release pool connection")
				}
				page, err = reader.ListPageContext(t.Context(), []byte("context_page"), nil, 2, 8)
				if err != nil || len(page) != 2 {
					t.Fatalf("independent page failed: %v", err)
				}
			})
		})
	}
}

func exerciseContextPage(t *testing.T, store nosql.DB) {
	t.Helper()
	reader, ok := store.(database.ContextPager)
	if !ok {
		t.Fatal("page context capability absent")
	}
	table := []byte("context_page")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	keys := [][]byte{
		[]byte("a"),
		{'a', 0},
		[]byte("b"),
		{255},
	}
	for _, key := range keys {
		if err := store.Set(table, key, []byte("original")); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("cursor-and-ownership", func(t *testing.T) {
		after := []byte(nil)
		for _, expected := range keys {
			page, err := reader.ListPageContext(t.Context(), table, after, 1, 8)
			if err != nil || len(page) != 1 || !bytes.Equal(page[0].Key, expected) || string(page[0].Value) != "original" {
				t.Fatalf("page or binary cursor differs: %v", err)
			}
			after = bytes.Clone(page[0].Key)
			page[0].Key[0] ^= 1
			page[0].Value[0] = 'X'
			value, err := store.Get(table, expected)
			if err != nil || string(value) != "original" {
				t.Fatalf("page exposed stored bytes: %v", err)
			}
		}
		page, err := reader.ListPageContext(t.Context(), table, after, 1, 8)
		if err != nil || len(page) != 0 {
			t.Fatalf("end cursor differs: %v", err)
		}
	})
	t.Run("partial-page-refused", func(t *testing.T) {
		if err := store.Set(table, []byte("b"), []byte("oversized")); err != nil {
			t.Fatal(err)
		}
		page, err := reader.ListPageContext(t.Context(), table, nil, 4, 8)
		if page != nil || err == nil {
			t.Fatal("oversized row exposed partial page")
		}
		if err := store.Set(table, []byte("b"), []byte("original")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("oversized-stored-key", func(t *testing.T) {
		key := bytes.Repeat([]byte("a"), 256)
		if err := store.Set(table, key, []byte("original")); err != nil {
			// Shared drivers enforce their 255-byte key schema at insertion.
			if _, readErr := store.Get(table, key); readErr == nil {
				t.Fatal("failed insert left oversized key")
			}
			return
		}
		page, err := reader.ListPageContext(t.Context(), table, nil, 128, 8)
		if page != nil || err == nil {
			t.Fatal("oversized stored key ignored")
		}
		if err := store.Del(table, key); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("invalid-limits", func(t *testing.T) {
		for _, bounds := range [][2]int{
			{0, 8},
			{129, 8},
			{1, 0},
			{1, database.MaxListPageValueBytes + 1},
			{128, database.MaxListPageValueBytes},
		} {
			page, err := reader.ListPageContext(t.Context(), table, nil, bounds[0], bounds[1])
			if page != nil || err == nil {
				t.Fatal("invalid page limits accepted")
			}
		}
		page, err := reader.ListPageContext(t.Context(), table, make([]byte, 256), 1, 8)
		if page != nil || err == nil {
			t.Fatal("oversized cursor accepted")
		}
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer release()
	for _, scenario := range []struct {
		name  string
		ctx   context.Context
		cause error
	}{
		{
			name:  "canceled",
			ctx:   canceled,
			cause: context.Canceled,
		}, {
			name:  "expired",
			ctx:   expired,
			cause: context.DeadlineExceeded,
		}, {
			name: "nil",
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			page, err := reader.ListPageContext(scenario.ctx, table, nil, 4, 8)
			if page != nil || err == nil || scenario.cause != nil && !errors.Is(err, scenario.cause) {
				t.Fatalf("cancellation or context lost: %v", err)
			}
		})
	}
	t.Run("missing-table", func(t *testing.T) {
		page, err := reader.ListPageContext(t.Context(), []byte("missing_context_page_table"), nil, 1, 8)
		if page != nil || err == nil {
			t.Fatal("missing table returned a page")
		}
	})
}
