//go:build !nobbolt

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestGetBoundedRefusesOversizedValue(t *testing.T) {
	store := new(DB)
	if err := store.Open(filepath.Join(t.TempDir(), "bounded.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	bucket, key := []byte("records"), []byte("key")
	if err := store.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(bucket, key, []byte("value")); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetBounded(bucket, key, 5); err != nil || string(got) != "value" {
		t.Fatalf("value at bound: %q, %v", got, err)
	}
	if _, err := store.GetBounded(bucket, key, 4); err == nil {
		t.Fatal("oversized point value accepted")
	}
	if _, err := store.GetBounded(bucket, []byte("missing"), 5); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	if err := store.Set(bucket, []byte("empty"), []byte{}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetBounded(bucket, []byte("empty"), 5); err != nil || len(got) != 0 {
		t.Fatalf("present empty value: %q, %v", got, err)
	}
	if _, err := store.GetBounded(bucket, key, 0); err == nil {
		t.Fatal("zero size bound accepted")
	}
}

func TestListPageBoundsAndExclusiveCursor(t *testing.T) {
	db := new(DB)
	if err := db.Open(filepath.Join(t.TempDir(), "page.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close page database: %v", err)
		}
	})
	bucket := []byte("records")
	if err := db.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b", "c"} {
		if err := db.Set(bucket, []byte(key), []byte("value")); err != nil {
			t.Fatal(err)
		}
	}
	first, err := db.ListPage(bucket, nil, 2, 5)
	if err != nil || len(first) != 2 || string(first[0].Key) != "a" ||
		string(first[1].Key) != "b" {
		t.Fatalf("first bounded page: %v, %v", first, err)
	}
	second, err := db.ListPage(bucket, first[1].Key, 2, 5)
	if err != nil || len(second) != 1 || string(second[0].Key) != "c" {
		t.Fatalf("exclusive cursor page: %v, %v", second, err)
	}
	if _, err := db.ListPage(bucket, nil, database.MaxListPageEntries+1,
		5); err == nil {
		t.Fatal("oversized page was accepted")
	}
	if _, err := db.ListPage(bucket, nil, 2, 4); err == nil {
		t.Fatal("oversized record was accepted")
	}
}
