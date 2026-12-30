// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

var contractLimits = database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}

func contractStore(t *testing.T, driver, dsn string) (nosql.DB, database.AtomicStore, []byte) {
	t.Helper()
	if driver == "badgerv1" || driver == "badgerv2" {
		table := []byte("records")
		store := atomicScanStore(t, driver, table)
		if store == nil {
			t.Skip("driver omitted from this build")
		}
		return nil, store, table
	}
	db, err := nosql.New(driver, dsn)
	if err != nil {
		t.Fatal("open atomic store", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	store, ok := db.(database.AtomicStore)
	if !ok {
		t.Fatal("AtomicStore missing")
	}
	table := []byte("atomic_" + uuid.New().String()[:8])
	if schema, ok := db.(database.AtomicSchema); ok {
		if err := schema.EnsureTransactionCapacity(table, contractLimits, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.DeleteTable(table); err != nil {
				t.Error(err)
			}
		})
	} else if err := db.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	return db, store, table
}

func runAtomicContract(t *testing.T, driver, dsn string) {
	_, store, table := contractStore(t, driver, dsn)
	ctx := t.Context()
	key := bytes.Repeat([]byte{0xff}, 1024)
	value := bytes.Repeat([]byte{0x72}, 2<<20)
	if err := store.Modify(ctx, contractLimits, func(tx database.WriteTransaction) error { return tx.Set(table, key, value) }); err != nil {
		t.Fatal(err)
	}
	key[0] = 0
	value[0] = 0
	originalKey := bytes.Repeat([]byte{0xff}, 1024)
	var escaped database.ReadTransaction
	if err := store.View(ctx, contractLimits, func(tx database.ReadTransaction) error {
		escaped = tx
		v, n, err := tx.GetPrefix(table, originalKey, 4)
		if err != nil {
			return err
		}
		if n != 2<<20 || !bytes.Equal(v, []byte("rrrr")) {
			t.Fatal("prefix/length mismatch")
		}
		v[0] = 0
		again, err := tx.Get(table, originalKey)
		if err != nil {
			return err
		}
		if again[0] != 0x72 {
			t.Fatal("borrowed value")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := escaped.Get(table, originalKey); !errors.Is(err, database.ErrTransactionClosed) {
		t.Fatal("escaped transaction", err)
	}
	marker := []byte("rollback")
	sentinel := errors.New("intentional rollback")
	for _, kind := range []string{"callback", "ignored", "cancel", "visitor"} {
		t.Run(kind, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			err := store.Modify(c, contractLimits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, marker, []byte("must not persist")); err != nil {
					return err
				}
				switch kind {
				case "callback":
					return sentinel
				case "ignored":
					_ = tx.Set(table, []byte{}, nil)
				case "cancel":
					cancel()
				case "visitor":
					_ = tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) { return false, sentinel })
				}
				return nil
			})
			if err == nil {
				t.Fatal("failed transaction committed")
			}
			if err := store.View(ctx, contractLimits, func(tx database.ReadTransaction) error {
				_, e := tx.Get(table, marker)
				if !database.IsErrNotFound(e) {
					t.Fatalf("rollback absent: %v", e)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := store.Modify(ctx, contractLimits, func(tx database.WriteTransaction) error {
		for _, k := range []string{"a", "b", "c", "d"} {
			if err := tx.Set(table, []byte(k), []byte(k)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, order := range []database.ScanOrder{database.ScanAscending, database.ScanDescending} {
		if err := store.View(ctx, contractLimits, func(tx database.ReadTransaction) error {
			opts := database.ScanOptions{First: []byte("b"), Last: []byte("d"), Limit: 9, Order: order}
			var keys []string
			err := tx.Scan(table, opts, func(k, v []byte) (bool, error) {
				keys = append(keys, string(k))
				k[0] = 0
				v[0] = 0
				opts.Last[0] = 'z'
				return true, nil
			})
			want := []string{"b", "c"}
			if order == database.ScanDescending {
				want = []string{"c", "b"}
			}
			if !reflect.DeepEqual(keys, want) {
				t.Fatalf("range %v want %v", keys, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Ignoring a write through a read-only callback must still fail the view.
	if err := store.View(ctx, contractLimits, func(tx database.ReadTransaction) error {
		writer, ok := tx.(database.WriteTransaction)
		if !ok {
			return nil
		}
		_ = writer.Set(table, []byte("a"), []byte("bad"))
		return nil
	}); err == nil {
		t.Fatal("read-only write not refused")
	}
}

func TestAtomicContractLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) { runAtomicContract(t, driver, filepath.Join(t.TempDir(), "data")) })
	}
}
func TestAtomicContractSQL(t *testing.T) {
	for _, fixture := range testutil.SQLBackends(t) {
		t.Run(fixture.Name, func(t *testing.T) { runAtomicContract(t, fixture.Name, fixture.DSN) })
	}
}

func TestAtomicSQLConcurrentCallbacks(t *testing.T) {
	for _, fixture := range testutil.SQLBackends(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			db, store, table := contractStore(t, fixture.Name, fixture.DSN)
			other, err := nosql.New(fixture.Name, fixture.DSN, nosql.WithSQLSchemaValidationOnly())
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			peer := other.(database.AtomicStore)
			if err := db.Set(table, []byte("counter"), []byte("0")); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			results := make(chan error, 2)
			for _, s := range []database.AtomicStore{store, peer} {
				wg.Add(1)
				go func(s database.AtomicStore) {
					defer wg.Done()
					calls := 0
					c, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					err := s.Modify(c, contractLimits, func(tx database.WriteTransaction) error {
						calls++
						v, e := tx.Get(table, []byte("counter"))
						if e != nil {
							return e
						}
						if string(v) != "0" {
							return fmt.Errorf("unexpected snapshot")
						}
						entered <- struct{}{}
						<-release
						return tx.Set(table, []byte("counter"), []byte("1"))
					})
					if calls != 1 {
						results <- fmt.Errorf("callback count %d", calls)
					} else {
						results <- err
					}
				}(s)
			}
			for range 2 {
				select {
				case <-entered:
				case <-time.After(12 * time.Second):
					close(release)
					wg.Wait()
					t.Fatal("parallel callback did not enter")
				}
			}
			close(release)
			wg.Wait()
			a, b := <-results, <-results
			if (a == nil) == (b == nil) {
				t.Fatalf("expected one serializable commit; success states %t %t", a == nil, b == nil)
			}
		})
	}
}

func TestAtomicSQLSchemaAndCancellation(t *testing.T) {
	for _, fixture := range testutil.SQLBackends(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			db, store, table := contractStore(t, fixture.Name, fixture.DSN)
			schema := db.(database.AtomicSchema)
			if err := schema.EnsureTransactionCapacity(table, contractLimits, false); err != nil {
				t.Fatal(err)
			}
			narrow := []byte("legacy_" + uuid.New().String()[:8])
			if err := db.CreateTable(narrow); err != nil {
				t.Fatal(err)
			}
			defer db.DeleteTable(narrow)
			if err := schema.EnsureTransactionCapacity(narrow, contractLimits, false); err == nil {
				t.Fatal("undersized schema accepted")
			}
			if err := schema.EnsureTransactionCapacity(narrow, contractLimits, true); err == nil {
				t.Fatal("legacy schema silently replaced")
			}
			runtime, err := nosql.New(fixture.Name, fixture.DSN, nosql.WithSQLSchemaValidationOnly())
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			if err := runtime.(database.AtomicSchema).EnsureTransactionCapacity([]byte("absent_"+uuid.New().String()[:8]), contractLimits, true); err == nil {
				t.Fatal("runtime prepared schema")
			}
			for _, name := range []string{"unsafe;table", "schema.table", "a\nname", ""} {
				if err := schema.EnsureTransactionCapacity([]byte(name), contractLimits, true); err == nil {
					t.Fatal("invalid identifier")
				}
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			calls := 0
			if err := store.Modify(cancelled, contractLimits, func(database.WriteTransaction) error { calls++; return nil }); !errors.Is(err, context.Canceled) || calls != 0 {
				t.Fatal("cancelled callback entered")
			}
			if err := store.Modify(t.Context(), contractLimits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, []byte("transient"), []byte("x")); err != nil {
					return err
				}
				_ = tx.CreateTable([]byte("missing_" + uuid.New().String()[:8]))
				return nil
			}); err == nil {
				t.Fatal("ignored unsupported DDL committed")
			}
			if err := store.View(t.Context(), contractLimits, func(tx database.ReadTransaction) error {
				_, err := tx.Get(table, []byte("transient"))
				if !database.IsErrNotFound(err) {
					t.Fatal("DDL rollback lost", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
