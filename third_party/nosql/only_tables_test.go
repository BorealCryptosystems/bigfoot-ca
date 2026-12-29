// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type exactTableInspector interface {
	HasOnlyTable([]byte) (bool, error)
	HasOnlyTables(...[]byte) (bool, error)
}

func TestExactLocalTableInventory(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store")
			var store database.DB
			open := func() exactTableInspector {
				t.Helper()
				var err error
				store, err = nosql.New(driver, path)
				if err != nil {
					t.Fatal(err)
				}
				inspector, ok := store.(exactTableInspector)
				if !ok {
					t.Fatal("exact table inventory unavailable")
				}
				return inspector
			}
			closeStore := func() {
				t.Helper()
				if store != nil {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
					store = nil
				}
			}
			t.Cleanup(closeStore)
			inspector := open()
			tables := [][]byte{[]byte("views"), []byte("family"), []byte("layout")}
			check := func(want bool, names ...[]byte) {
				t.Helper()
				got, err := inspector.HasOnlyTables(names...)
				if err != nil || got != want {
					t.Fatalf("inventory %q = %t, %v; want %t", names, got, err, want)
				}
			}
			check(false, tables...)
			for _, invalid := range [][][]byte{nil, {nil}, {[]byte("bad/name")}, {tables[0], tables[0]}} {
				if got, err := inspector.HasOnlyTables(invalid...); err == nil || got {
					t.Fatalf("invalid inventory accepted: %q", invalid)
				}
			}
			for index, table := range tables {
				if err := store.CreateTable(table); err != nil {
					t.Fatal(err)
				}
				check(index == len(tables)-1, tables...)
				got, err := inspector.HasOnlyTable(tables[0])
				if err != nil || got != (index == 0) {
					t.Fatalf("single-table compatibility: %t, %v", got, err)
				}
			}
			key, value := []byte{0, 255, 'k'}, []byte{1, 0, 255}
			for _, table := range tables {
				if err := store.Set(table, key, value); err != nil {
					t.Fatal(err)
				}
			}
			check(true, tables...)
			check(false, tables[:2]...)
			if err := store.CreateTable([]byte("unexpected_empty")); err != nil {
				t.Fatal(err)
			}
			check(false, tables...)
			if err := store.DeleteTable([]byte("unexpected_empty")); err != nil {
				t.Fatal(err)
			}
			closeStore()
			inspector = open()
			check(true, tables...)
			for _, table := range tables {
				got, err := store.Get(table, key)
				if err != nil || !bytes.Equal(got, value) {
					t.Fatalf("inventory changed values: %x, %v", got, err)
				}
			}
		})
	}
}
