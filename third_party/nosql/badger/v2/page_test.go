//go:build !nobadger && !nobadgerv2

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"
	"testing"

	badger "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
)

func TestExternalValueUsesExactBound(t *testing.T) {
	raw, err := badger.Open(badger.DefaultOptions(t.TempDir()).
		WithValueThreshold(1).WithLogger(nil))
	if err != nil {
		t.Fatal(err)
	}
	store := &DB{db: raw}
	defer store.Close()
	bucket, key := []byte("records"), []byte("key")
	if err := store.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{5, 128, 16384} {
		value := bytes.Repeat([]byte("v"), size)
		if err := store.Set(bucket, key, value); err != nil {
			t.Fatal(err)
		}
		if got, err := store.GetBounded(bucket, key, size); err != nil ||
			!bytes.Equal(got, value) {
			t.Fatalf("external point value at bound %d: %v", size, err)
		}
		if _, err := store.GetBounded(bucket, key, size-1); err == nil {
			t.Fatalf("external point value above bound %d accepted", size-1)
		}
		if page, err := store.ListPage(bucket, nil, 1, size); err != nil ||
			len(page) != 1 || !bytes.Equal(page[0].Value, value) {
			t.Fatalf("external page value at bound %d: %v", size, err)
		}
		if _, err := store.ListPage(bucket, nil, 1, size-1); err == nil {
			t.Fatalf("external page value above bound %d accepted", size-1)
		}
	}
}

func TestGetBoundedRefusesOversizedValue(t *testing.T) {
	store := new(DB)
	if err := store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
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
	store := new(DB)
	if err := store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	bucket := []byte("page")
	if err := store.CreateTable(bucket); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b", "c"} {
		if err := store.Set(bucket, []byte(key), []byte("value")); err != nil {
			t.Fatal(err)
		}
	}
	first, err := store.ListPage(bucket, nil, 2, 5)
	if err != nil || len(first) != 2 || string(first[0].Key) != "a" ||
		string(first[1].Key) != "b" {
		t.Fatalf("first bounded page: %v, %v", first, err)
	}
	second, err := store.ListPage(bucket, first[1].Key, 2, 5)
	if err != nil || len(second) != 1 || string(second[0].Key) != "c" {
		t.Fatalf("exclusive cursor page: %v, %v", second, err)
	}
	if _, err := store.ListPage(bucket, nil, database.MaxListPageEntries+1, 5); err == nil {
		t.Fatal("oversized page accepted")
	}
	if _, err := store.ListPage(bucket, nil, 2, 4); err == nil {
		t.Fatal("oversized stored value accepted")
	}
}
