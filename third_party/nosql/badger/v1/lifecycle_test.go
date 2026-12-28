//go:build !nobadger && !nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestClosedDatabaseOperations(t *testing.T) {
	store := new(DB)
	path := t.TempDir()
	if err := store.Open(path); err != nil {
		t.Fatal(err)
	}
	bucket, key := []byte("records"), []byte("key")
	if err := store.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(bucket, key, []byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := store.Open(t.TempDir()); err == nil {
		t.Fatal("second open replaced the live handle")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"get": func() error {
			_, err := store.Get(bucket, key)
			return err
		},
		"bounded": func() error {
			_, err := store.GetBounded(bucket, key, 16)
			return err
		},
		"page": func() error {
			_, err := store.ListPage(bucket, nil, 2, 16)
			return err
		},
		"list": func() error {
			_, err := store.List(bucket)
			return err
		},
		"get-context": func() error {
			_, err := store.GetContext(context.Background(), bucket, key)
			return err
		},
		"bounded-context": func() error {
			_, err := store.GetBoundedContext(context.Background(), bucket, key, 16)
			return err
		},
		"page-context": func() error {
			_, err := store.ListPageContext(context.Background(), bucket, nil, 2, 16)
			return err
		},
		"set":    func() error { return store.Set(bucket, key, []byte("other")) },
		"delete": func() error { return store.Del(bucket, key) },
		"cas": func() error {
			_, _, err := store.CmpAndSwap(bucket, key, []byte("value"), []byte("other"))
			return err
		},
		"create-table": func() error { return store.CreateTable(bucket) },
		"delete-table": func() error { return store.DeleteTable(bucket) },
		"table-exists": func() error {
			_, err := store.TableExists(bucket)
			return err
		},
		"any": func() error {
			_, err := store.HasAny(bucket)
			return err
		},
		"only-table": func() error {
			_, err := store.HasOnlyTable(bucket)
			return err
		},
		"only-role": func() error {
			_, err := store.HasOnlyEmptyRoleTable(bucket)
			return err
		},
		"empty": func() error {
			_, err := store.HasNoTablesOrKeys()
			return err
		},
		"update": func() error {
			tx := new(database.Tx)
			tx.Set(bucket, key, []byte("other"))
			return store.Update(tx)
		},
		"update-context": func() error {
			tx := new(database.Tx)
			tx.Set(bucket, key, []byte("other"))
			return store.UpdateContext(context.Background(), tx)
		},
		"compact": func() error { return store.Compact(0.5) },
		"close":   store.Close,
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, database.ErrTransactionClosed) {
				t.Fatalf("closed operation: %v", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.ListContext(ctx, bucket); !errors.Is(err, context.Canceled) {
		t.Fatalf("closed canceled list lost its diagnostic: %v", err)
	}
	if err := store.Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	value, err := store.GetBounded(bucket, key, 16)
	if err != nil || string(value) != "value" {
		t.Fatalf("reopen changed durable value: %q, %v", value, err)
	}
}

func TestCloseWithConcurrentOperations(t *testing.T) {
	store := new(DB)
	if err := store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	bucket, key := []byte("records"), []byte("key")
	if err := store.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(bucket, key, []byte("value")); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var workers sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			<-start
			for iteration := 0; iteration < 32; iteration++ {
				var err error
				switch worker % 4 {
				case 0:
					_, err = store.GetBounded(bucket, key, 16)
				case 1:
					_, err = store.ListPage(bucket, nil, 2, 16)
				case 2:
					_, err = store.Get(bucket, key)
				case 3:
					err = store.Set(bucket, key, []byte("value"))
				}
				if err != nil && !errors.Is(err, database.ErrTransactionClosed) {
					t.Errorf("concurrent operation: %v", err)
					return
				}
			}
		}(worker)
	}
	close(start)
	if err := store.Close(); err != nil {
		t.Error(err)
	}
	workers.Wait()
	if _, err := store.Get(bucket, key); !errors.Is(err, database.ErrTransactionClosed) {
		t.Fatalf("post-close read: %v", err)
	}
}

func TestTableBatchWithClose(t *testing.T) {
	store := new(DB)
	if err := store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	bucket := []byte("records")
	tx := new(database.Tx)
	tx.CreateTable(bucket)
	if err := store.Update(tx); err != nil {
		t.Fatal(err)
	}
	tx = new(database.Tx)
	tx.DeleteTable(bucket)
	if err := store.Update(tx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}
