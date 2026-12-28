//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
)

func transactionStore(t *testing.T) *DB {
	t.Helper()
	db := &DB{}
	if err := db.Open(filepath.Join(t.TempDir(), "store.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func TestTransactions(t *testing.T) {
	db := transactionStore(t)
	ctx := context.Background()
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64}
	table := []byte("records")
	var expired database.WriteTransaction
	err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
		expired = tx
		found, err := tx.TableExists(table)
		if err != nil || found {
			t.Fatalf("unexpected initial table: %v %v", found, err)
		}
		if err := tx.CreateTable(table); err != nil {
			return err
		}
		if err := tx.CreateTable(table); err != nil {
			return err
		}
		if _, err := tx.Get(table, []byte("missing")); !errors.Is(err, database.ErrNotFound) {
			t.Fatalf("missing key: %v", err)
		}
		key, value := []byte("key"), []byte("original")
		if err := tx.Set(table, key, value); err != nil {
			return err
		}
		key[0], value[0] = 'X', 'X'
		return tx.Set(table, []byte("empty"), []byte{})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expired.Get(table, []byte("key")); !errors.Is(err, database.ErrTransactionClosed) {
		t.Fatalf("escaped transaction: %v", err)
	}
	if err := db.View(ctx, limits, func(tx database.ReadTransaction) error {
		value, err := tx.Get(table, []byte("key"))
		if err != nil || string(value) != "original" {
			t.Fatalf("committed copy: %q %v", value, err)
		}
		value[0] = 'Z'
		value, err = tx.Get(table, []byte("key"))
		if err != nil || string(value) != "original" {
			t.Fatalf("borrowed read: %q %v", value, err)
		}
		empty, err := tx.Get(table, []byte("empty"))
		if err != nil || empty == nil || len(empty) != 0 {
			t.Fatalf("empty value confused with absence: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	refusal := errors.New("operation refused")
	if err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
		if err := tx.Set(table, []byte("key"), []byte("changed")); err != nil {
			return err
		}
		if err := tx.CreateTable([]byte("rolled-back")); err != nil {
			return err
		}
		return refusal
	}); !errors.Is(err, refusal) {
		t.Fatalf("callback refusal lost: %v", err)
	}
	if err := db.View(ctx, limits, func(tx database.ReadTransaction) error {
		found, err := tx.TableExists([]byte("rolled-back"))
		if err != nil || found {
			t.Fatalf("table creation escaped rollback: %v %v", found, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	value, err := db.Get(table, []byte("key"))
	if err != nil || string(value) != "original" {
		t.Fatalf("mutation escaped rollback: %q %v", value, err)
	}
}

func TestTransactionRefusals(t *testing.T) {
	db := transactionStore(t)
	table, key := []byte("records"), []byte("key")
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64}
	ctx := context.Background()
	if err := db.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		want error
		fail func(database.WriteTransaction) error
	}{
		{
			name: "invalid key",
			want: database.ErrInvalidTransaction,
			fail: func(tx database.WriteTransaction) error {
				return tx.Set(table, nil, nil)
			},
		},
		{
			name: "large value",
			want: database.ErrRecordTooLarge,
			fail: func(tx database.WriteTransaction) error {
				return tx.Set(table, key, bytes.Repeat([]byte{'x'}, 65))
			},
		},
		{
			name: "missing table",
			want: database.ErrTableNotFound,
			fail: func(tx database.WriteTransaction) error {
				_, err := tx.Get([]byte("missing"), key)
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, key, []byte("must-roll-back")); err != nil {
					return err
				}
				if err := test.fail(tx); !errors.Is(err, test.want) {
					t.Fatalf("wrong refusal: %v", err)
				}
				// Deliberately returning success must not commit the failed operation.
				return nil
			})
			if !errors.Is(err, test.want) {
				t.Fatalf("ignored error committed: %v", err)
			}
			if _, err := db.Get(table, key); !database.IsErrNotFound(err) {
				t.Fatalf("partial write remained: %v", err)
			}
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	err := db.Modify(canceled, limits, func(tx database.WriteTransaction) error {
		if err := tx.Set(table, key, []byte("canceled")); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	if _, err := db.Get(table, key); !database.IsErrNotFound(err) {
		t.Fatalf("canceled write remained: %v", err)
	}
	err = db.View(ctx, limits, func(tx database.ReadTransaction) error {
		writer, ok := tx.(database.WriteTransaction)
		if !ok {
			return nil
		}
		if err := writer.Set(table, key, []byte("forbidden")); !errors.Is(err, database.ErrTransactionReadOnly) {
			t.Fatalf("read-only mutation: %v", err)
		}
		return nil
	})
	if !errors.Is(err, database.ErrTransactionReadOnly) {
		t.Fatalf("read-only refusal lost: %v", err)
	}
}

func TestTransactionScan(t *testing.T) {
	db := transactionStore(t)
	table := []byte("records")
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64}
	ctx := context.Background()
	if err := db.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "aa", "b", "c"} {
		if err := db.Set(table, []byte(key), []byte(key)); err != nil {
			t.Fatal(err)
		}
	}
	var keys []string
	if err := db.View(ctx, limits, func(tx database.ReadTransaction) error {
		return tx.Scan(table, database.ScanOptions{Start: []byte("aa"), Limit: 2}, func(key, value []byte) (bool, error) {
			keys = append(keys, string(key))
			key[0], value[0] = 'X', 'X'
			return true, nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "aa" || keys[1] != "b" {
		t.Fatalf("scan order or bound: %v", keys)
	}
	visitorError := errors.New("visitor failed")
	err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
		if err := tx.Del(table, []byte("c")); err != nil {
			return err
		}
		err := tx.Scan(table, database.ScanOptions{Limit: 1}, func(key, value []byte) (bool, error) {
			if string(key) != "a" || string(value) != "a" {
				t.Fatal("scan result changed the store")
			}
			return false, visitorError
		})
		if !errors.Is(err, visitorError) {
			t.Fatalf("visitor error: %v", err)
		}
		return nil
	})
	if !errors.Is(err, visitorError) {
		t.Fatalf("visitor failure ignored: %v", err)
	}
	if value, err := db.Get(table, []byte("c")); err != nil || string(value) != "c" {
		t.Fatalf("delete escaped rollback: %q %v", value, err)
	}
}

func TestFileOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	db := &DB{}
	option := database.WithFileOptions(database.FileOptions{ExistingOnly: true, LockTimeout: time.Second})
	if err := db.Open(path, option); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing existing-only file: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("existing-only open created file: %v", err)
	}
	if err := db.Open(path); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	checked := false
	option = database.WithFileOptions(database.FileOptions{
		ExistingOnly: true, ReadOnly: true, LockTimeout: time.Second,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			checked = true
			if name != path || flags&os.O_CREATE != 0 || flags&os.O_RDWR != 0 {
				t.Fatal("file access options changed")
			}
			return os.OpenFile(name, flags, mode)
		},
	})
	if err := db.Open(path, option); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTable([]byte("forbidden")); err == nil {
		t.Fatal("read-only file accepted writes")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("opened file was not checked")
	}
}

func TestTransactionCancellationAndBounds(t *testing.T) {
	db := transactionStore(t)
	table, key := []byte("records"), []byte("key")
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 64}
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	called := false
	if err := db.View(canceled, limits, func(database.ReadTransaction) error {
		called = true
		return nil
	}); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("canceled view ran callback: %v %v", called, err)
	}
	if err := db.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := db.Set(table, key, bytes.Repeat([]byte{'x'}, 65)); err != nil {
		t.Fatal(err)
	}
	if err := db.View(ctx, limits, func(tx database.ReadTransaction) error {
		_, err := tx.Get(table, key)
		return err
	}); !errors.Is(err, database.ErrRecordTooLarge) {
		t.Fatalf("oversized stored value: %v", err)
	}
	if err := db.View(ctx, limits, func(tx database.ReadTransaction) error {
		return tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			t.Fatal("oversized value reached visitor")
			return false, nil
		})
	}); !errors.Is(err, database.ErrRecordTooLarge) {
		t.Fatalf("oversized scanned value: %v", err)
	}
	if err := db.Set(table, key, []byte("original")); err != nil {
		t.Fatal(err)
	}
	err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
		return tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			if err := tx.Del(table, key); !errors.Is(err, database.ErrInvalidTransaction) {
				t.Fatalf("reentrant transaction was accepted: %v", err)
			}
			return false, nil
		})
	})
	if !errors.Is(err, database.ErrInvalidTransaction) {
		t.Fatalf("reentrant refusal was ignored: %v", err)
	}
	if value, err := db.Get(table, key); err != nil || string(value) != "original" {
		t.Fatalf("reentrant operation mutated storage: %q %v", value, err)
	}
}

func TestTransactionConcurrent(t *testing.T) {
	db := transactionStore(t)
	ctx := context.Background()
	limits := database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 8}
	table, key := []byte("records"), []byte("counter")
	if err := db.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := db.Set(table, key, make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	const workers, increments = 8, 10
	var wg sync.WaitGroup
	failures := make(chan error, workers)
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range increments {
				err := db.Modify(ctx, limits, func(tx database.WriteTransaction) error {
					value, err := tx.Get(table, key)
					if err != nil {
						return err
					}
					if len(value) != 8 {
						return errors.New("invalid counter")
					}
					binary.BigEndian.PutUint64(value, binary.BigEndian.Uint64(value)+1)
					return tx.Set(table, key, value)
				})
				if err != nil {
					failures <- err
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	value, err := db.Get(table, key)
	if err != nil || len(value) != 8 || binary.BigEndian.Uint64(value) != workers*increments {
		t.Fatalf("concurrent update lost: %x %v", value, err)
	}
}
