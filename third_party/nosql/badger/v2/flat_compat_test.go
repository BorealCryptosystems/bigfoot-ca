//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"
	"testing"
	"time"

	native "github.com/dgraph-io/badger/v2"
	"github.com/dgraph-io/badger/v2/options"
	"github.com/smallstep/nosql/database"
)

func nativeFlatFixture(t *testing.T, dir string) *native.DB {
	t.Helper()
	settings := native.DefaultOptions(dir).WithSyncWrites(true).WithTruncate(false).WithLogger(nil).
		WithTableLoadingMode(options.FileIO).WithValueLogLoadingMode(options.FileIO)
	opened, err := native.Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	return opened
}

func TestFlatNativeCompatibility(t *testing.T) {
	dir := t.TempDir()
	oldKey, newKey := []byte{1, 4, 0}, []byte{2, 0, 1}
	physical := nativeFlatFixture(t, dir)
	if err := physical.Update(func(tx *native.Txn) error { return tx.Set(oldKey, []byte("old record")) }); err != nil {
		t.Fatal(err)
	}
	if err := physical.Close(); err != nil {
		t.Fatal(err)
	}
	table := []byte("records")
	store, err := OpenFlatKeyspace(dir, database.FlatKeyspaceOptions{
		Table:        table,
		ExistingOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	limits := database.TransactionLimits{
		MaxKeyBytes:   32,
		MaxValueBytes: 64,
	}
	err = store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
		value, err := tx.Get(table, oldKey)
		if err != nil {
			return err
		}
		if string(value) != "old record" {
			return errors.New("existing raw value changed")
		}
		return tx.Set(table, newKey, []byte("new record"))
	})
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	physical = nativeFlatFixture(t, dir)
	defer func() {
		if err := physical.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := physical.View(func(tx *native.Txn) error {
		iterator := tx.NewIterator(native.DefaultIteratorOptions)
		defer iterator.Close()
		var keys [][]byte
		for iterator.Rewind(); iterator.Valid(); iterator.Next() {
			keys = append(keys, iterator.Item().KeyCopy(nil))
		}
		if len(keys) != 2 || !bytes.Equal(keys[0], oldKey) || !bytes.Equal(keys[1], newKey) {
			return errors.New("table prefix or marker changed the raw format")
		}
		for _, record := range []struct {
			key   []byte
			value []byte
		}{
			{
				key:   oldKey,
				value: []byte("old record"),
			},
			{
				key:   newKey,
				value: []byte("new record"),
			},
		} {
			item, err := tx.Get(record.key)
			if err != nil {
				return err
			}
			value, err := item.ValueCopy(nil)
			if err != nil {
				return err
			}
			if !bytes.Equal(value, record.value) {
				return errors.New("native reader lost exact bytes")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFlatReadBounds(t *testing.T) {
	for _, scenario := range []string{"key", "value", "ttl"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			key, value := []byte("key"), []byte("value")
			if scenario == "key" {
				key = bytes.Repeat([]byte("k"), 33)
			}
			if scenario == "value" {
				value = make([]byte, 65)
			}
			physical := nativeFlatFixture(t, dir)
			err := physical.Update(func(tx *native.Txn) error {
				entry := native.NewEntry(key, value)
				if scenario == "ttl" {
					entry = entry.WithTTL(time.Hour)
				}
				return tx.SetEntry(entry)
			})
			if closeErr := physical.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if err != nil {
				t.Fatal(err)
			}
			table := []byte("records")
			store, err := OpenFlatKeyspace(dir, database.FlatKeyspaceOptions{
				Table:        table,
				ExistingOnly: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			}()
			limits := database.TransactionLimits{
				MaxKeyBytes:   32,
				MaxValueBytes: 64,
			}
			called := false
			err = store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
				return tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
					called = true
					return false, nil
				})
			})
			expected := database.ErrRecordTooLarge
			if scenario == "ttl" {
				expected = database.ErrInvalidStoreLayout
			}
			if !errors.Is(err, expected) || called {
				t.Fatal("invalid stored record reached visitor", err)
			}
			err = store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
				_, err := tx.Get(table, key)
				return err
			})
			if scenario == "key" {
				expected = database.ErrInvalidTransaction
			}
			if !errors.Is(err, expected) {
				t.Fatal("invalid point read was accepted", err)
			}
		})
	}
}
