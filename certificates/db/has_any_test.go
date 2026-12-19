// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"path/filepath"
	"testing"
)

func TestAuthorityStoreHasAnyDelegatesToBBolt(t *testing.T) {
	store, err := OpenForRole(&Config{
		Type:       "bbolt",
		DataSource: filepath.Join(t.TempDir(), "authority.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Shutdown() })
	table := []byte("acme_order_schema_v3")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	occupied, err := store.HasAny(table)
	if err != nil || occupied {
		t.Fatalf("empty table inspection = %t, %v", occupied, err)
	}
	if err := store.Set(table, []byte("complete"), []byte("v3")); err != nil {
		t.Fatal(err)
	}
	occupied, err = store.HasAny(table)
	if err != nil || !occupied {
		t.Fatalf("occupied table inspection = %t, %v", occupied, err)
	}
	if _, err := store.HasAny(nil); err == nil {
		t.Fatal("empty table name was inspected")
	}
	var missing *DB
	if _, err := missing.HasAny(table); err == nil {
		t.Fatal("nil store reported an empty table")
	}
}
