// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func localKeyspaceOptions() nosql.LocalKeyspaceOptions {
	return nosql.LocalKeyspaceOptions{
		FileName:    "ledger.db",
		Table:       []byte("records"),
		LockTimeout: 50 * time.Millisecond,
	}
}

func ownLocalKeyspace(t *testing.T, store database.AtomicStore) func() {
	t.Helper()
	closed := false
	closeStore := func() {
		t.Helper()
		if !closed {
			closed = true
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(closeStore)
	return closeStore
}

func previousLocalKeyspace(t *testing.T, driver, dir string) database.AtomicStore {
	t.Helper()
	if driver != "bbolt" {
		store, err := nosql.OpenFlatKeyspace(driver, dir, database.FlatKeyspaceOptions{Table: []byte("records")})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store, err := nosql.New(driver, filepath.Join(dir, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	atomic, ok := store.(database.AtomicStore)
	if !ok {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
		t.Fatal("file store lacks atomic transactions")
	}
	return atomic
}

func checkLocalKeyspace(t *testing.T, store database.AtomicStore, want map[string]string) {
	t.Helper()
	got := make(map[string]string)
	err := store.View(t.Context(), database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64},
		func(tx database.ReadTransaction) error {
			return tx.Scan([]byte("records"), database.ScanOptions{Limit: 10},
				func(key, value []byte) (bool, error) {
					got[string(key)] = string(value)
					return true, nil
				})
		})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("rows = %v, want %v: %v", got, want, err)
	}
}

func TestLocalKeyspaceCompatibility(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			options := localKeyspaceOptions()
			dir := filepath.Join(t.TempDir(), "store")
			if _, err := nosql.DriverScope(driver); err != nil {
				store, err := nosql.OpenLocalKeyspace(driver, dir, options)
				if store != nil || !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("omitted driver did not refuse: %v", err)
				}
				if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("omitted driver created files")
				}
				return
			}
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			old := previousLocalKeyspace(t, driver, dir)
			closeOld := ownLocalKeyspace(t, old)
			limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64}
			err := old.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				if err := tx.CreateTable(options.Table); err != nil {
					return err
				}
				return tx.Set(options.Table, []byte("old"), []byte("before"))
			})
			if err != nil {
				t.Fatal(err)
			}
			closeOld()
			options.ExistingOnly = true
			store, err := nosql.OpenLocalKeyspace(driver, dir, options)
			if err != nil {
				t.Fatal(err)
			}
			closeStore := ownLocalKeyspace(t, store)
			options.Table[0] = 'X'
			table := []byte("records")
			checkLocalKeyspace(t, store, map[string]string{"old": "before"})
			err = store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				return tx.Set(table, []byte("new"), []byte("after"))
			})
			if err != nil {
				t.Fatal(err)
			}
			rejected := errors.New("rollback requested")
			err = store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, []byte("rejected"), []byte("absent")); err != nil {
					return err
				}
				return rejected
			})
			if !errors.Is(err, rejected) {
				t.Fatalf("rollback cause lost: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			err = store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, []byte("canceled"), []byte("absent")); err != nil {
					return err
				}
				cancel()
				return nil
			})
			cancel()
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v", err)
			}
			want := map[string]string{"old": "before", "new": "after"}
			checkLocalKeyspace(t, store, want)
			closeStore()
			old = previousLocalKeyspace(t, driver, dir)
			closeOld = ownLocalKeyspace(t, old)
			checkLocalKeyspace(t, old, want)
			closeOld()

			before := flatFiles(t, dir)
			release := lockFlatInspection(t, filepath.Join(filepath.Dir(dir), "owner.lock"))
			t.Cleanup(release)
			options.Table = table
			options.ReadOnly = true
			options.BorrowedReadLock = true
			store, err = nosql.OpenLocalKeyspace(driver, dir, options)
			if err != nil {
				t.Fatal(err)
			}
			closeStore = ownLocalKeyspace(t, store)
			checkLocalKeyspace(t, store, want)
			called := false
			err = store.Modify(t.Context(), limits, func(database.WriteTransaction) error {
				called = true
				return nil
			})
			if called || !errors.Is(err, database.ErrTransactionReadOnly) {
				t.Fatalf("read-only mutation accepted: %v", err)
			}
			closeStore()
			if after := flatFiles(t, dir); !reflect.DeepEqual(before, after) {
				t.Fatal("inspection changed physical bytes")
			}
		})
	}
}

func TestLocalKeyspaceCreation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			dir := t.TempDir()
			options := localKeyspaceOptions()
			store, err := nosql.OpenLocalKeyspace(driver, dir, options)
			if _, unavailable := nosql.DriverScope(driver); unavailable != nil {
				if store != nil || !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("omitted driver accepted creation: %v", err)
				}
				if files := flatFiles(t, dir); len(files) != 0 {
					t.Fatal("omitted driver changed directory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			closeStore := ownLocalKeyspace(t, store)
			err = store.Modify(t.Context(), database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64},
				func(tx database.WriteTransaction) error {
					if err := tx.CreateTable(options.Table); err != nil {
						return err
					}
					return tx.Set(options.Table, []byte("created"), []byte("value"))
				})
			if err != nil {
				t.Fatal(err)
			}
			closeStore()
			before := flatFiles(t, dir)
			if driver == "bbolt" {
				duplicate, err := nosql.OpenLocalKeyspace(driver, dir, options)
				if duplicate != nil || !errors.Is(err, os.ErrExist) {
					t.Fatalf("exclusive creation lost: %v", err)
				}
				if after := flatFiles(t, dir); !reflect.DeepEqual(before, after) {
					t.Fatal("duplicate creation altered source")
				}
			}
			old := previousLocalKeyspace(t, driver, dir)
			closeOld := ownLocalKeyspace(t, old)
			checkLocalKeyspace(t, old, map[string]string{"created": "value"})
			closeOld()
			options.ExistingOnly = true
			store, err = nosql.OpenLocalKeyspace(driver, dir, options)
			if err != nil {
				t.Fatal(err)
			}
			closeStore = ownLocalKeyspace(t, store)
			checkLocalKeyspace(t, store, map[string]string{"created": "value"})
			closeStore()
		})
	}
}

func TestLocalKeyspaceRefusesWrongLayout(t *testing.T) {
	for _, pair := range [][2]string{{"bbolt", "badgerv1"}, {"bbolt", "badgerv2"}, {"badgerv1", "bbolt"}, {"badgerv2", "bbolt"}} {
		t.Run(fmt.Sprintf("%s-as-%s", pair[0], pair[1]), func(t *testing.T) {
			dir := t.TempDir()
			options := localKeyspaceOptions()
			if _, unavailable := nosql.DriverScope(pair[0]); unavailable != nil {
				store, err := nosql.OpenLocalKeyspace(pair[0], dir, options)
				if store != nil || !errors.Is(err, database.ErrOpNotSupported) || len(flatFiles(t, dir)) != 0 {
					t.Fatalf("omitted source accepted: %v", err)
				}
				return
			}
			store := previousLocalKeyspace(t, pair[0], dir)
			ownLocalKeyspace(t, store)()
			before := flatFiles(t, dir)
			options.ExistingOnly = true
			wrong, err := nosql.OpenLocalKeyspace(pair[1], dir, options)
			if wrong != nil || err == nil {
				t.Fatal("wrong layout accepted")
			}
			if _, unavailable := nosql.DriverScope(pair[1]); unavailable != nil {
				if !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("omitted target diagnostic: %v", err)
				}
			} else if !errors.Is(err, database.ErrInvalidStoreLayout) {
				t.Fatalf("wrong layout diagnostic: %v", err)
			}
			if !reflect.DeepEqual(before, flatFiles(t, dir)) {
				t.Fatal("wrong-layout refusal modified source")
			}
		})
	}
}
