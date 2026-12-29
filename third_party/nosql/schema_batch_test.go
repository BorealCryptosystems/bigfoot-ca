// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestLocalSchemaBatchRollback(t *testing.T) {
	for _, driver := range []string{BBoltDriver, BadgerV1Driver, BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			store, err := New(driver, filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			table, control := []byte("records"), []byte("control")
			if err := store.CreateTable(control); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(control, []byte("version"), []byte("one")); err != nil {
				t.Fatal(err)
			}
			failed := new(database.Tx)
			failed.CreateTable(table)
			failed.Set(table, []byte("a"), []byte("value"))
			failed.Cmp(control, []byte("version"), []byte("wrong"))
			if err := store.Update(failed); !errors.Is(err, database.ErrCompareFailed) {
				t.Fatal("create rollback", err)
			}
			if exists, err := TableExists(store, table); err != nil || exists {
				t.Fatal("created table survived rollback", err)
			}
			created := new(database.Tx)
			created.CreateTable(table)
			created.Set(table, []byte("a"), []byte("one"))
			created.Set(table, []byte("b"), []byte("two"))
			if err := store.Update(created); err != nil {
				t.Fatal(err)
			}
			failed = new(database.Tx)
			failed.DeleteTable(table)
			failed.Cmp(control, []byte("version"), []byte("wrong"))
			if err := store.Update(failed); !errors.Is(err, database.ErrCompareFailed) {
				t.Fatal("delete rollback", err)
			}
			if exists, err := TableExists(store, table); err != nil || !exists {
				t.Fatal("deleted table not restored on rollback", err)
			}
			for key, value := range map[string]string{"a": "one", "b": "two"} {
				actual, err := store.Get(table, []byte(key))
				if err != nil || !bytes.Equal(actual, []byte(value)) {
					t.Fatal("data lost on rollback", err)
				}
			}
			deleted := new(database.Tx)
			deleted.DeleteTable(table)
			deleted.Cmp(control, []byte("version"), []byte("one"))
			if err := store.Update(deleted); err != nil {
				t.Fatal(err)
			}
			if exists, err := TableExists(store, table); err != nil || exists {
				t.Fatal("successful table deletion failed", err)
			}
			if _, err := store.Get(table, []byte("a")); !database.IsErrNotFound(err) {
				t.Fatal("deleted data retained", err)
			}
		})
	}
}
