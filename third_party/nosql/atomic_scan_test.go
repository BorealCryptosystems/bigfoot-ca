// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func atomicScanStore(t *testing.T, driver string, table []byte) database.AtomicStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store")
	var store database.AtomicStore
	var err error
	if driver == nosql.BBoltDriver {
		var opened nosql.DB
		opened, err = nosql.New(driver, path)
		if err == nil {
			var ok bool
			store, ok = opened.(database.AtomicStore)
			if !ok {
				t.Fatal(errors.Join(errors.New("transaction capability unavailable"), opened.Close()))
			}
		}
	} else {
		store, err = nosql.OpenFlatKeyspace(driver, path, database.FlatKeyspaceOptions{Table: table})
	}
	if errors.Is(err, database.ErrOpNotSupported) {
		if store != nil {
			t.Fatal("omitted driver exposed a store")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("omitted driver touched disk")
		}
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func TestAtomicScanOrder(t *testing.T) {
	for _, driver := range []string{nosql.BBoltDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			table := []byte("records")
			store := atomicScanStore(t, driver, table)
			if store == nil {
				return
			}
			limits := database.TransactionLimits{
				MaxKeyBytes:   4,
				MaxValueBytes: 4,
			}
			keys := []string{"\x00\x01", "a", "aa", "ab", "c", "\xff"}
			err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
				if err := tx.CreateTable(table); err != nil {
					return err
				}
				for _, key := range keys {
					if err := tx.Set(table, []byte(key), []byte(key)); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name     string
				order    database.ScanOrder
				start    string
				limit    int
				expected []string
			}{
				{name: "default", limit: 20, expected: keys},
				{name: "ascending gap", start: "b", limit: 20, expected: []string{"c", "\xff"}},
				{name: "ascending exact", start: "aa", limit: 2, expected: []string{"aa", "ab"}},
				{name: "reverse all", order: database.ScanDescending, limit: 20, expected: []string{"\xff", "c", "ab", "aa", "a", "\x00\x01"}},
				{name: "reverse exact", order: database.ScanDescending, start: "aa", limit: 20, expected: []string{"aa", "a", "\x00\x01"}},
				{name: "reverse gap", order: database.ScanDescending, start: "b", limit: 2, expected: []string{"ab", "aa"}},
				{name: "reverse prefix", order: database.ScanDescending, start: "ab\x00", limit: 2, expected: []string{"ab", "aa"}},
				{name: "reverse above", order: database.ScanDescending, start: "\xff\xff", limit: 1, expected: []string{"\xff"}},
				{name: "reverse below", order: database.ScanDescending, start: "\x00", limit: 2},
				{name: "ascending above", start: "\xff\xff", limit: 2},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var found []string
					err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						return tx.Scan(table, database.ScanOptions{
							Start: []byte(tc.start),
							Limit: tc.limit,
							Order: tc.order,
						}, func(key, value []byte) (bool, error) {
							if !bytes.Equal(key, value) {
								t.Fatal("snapshot row differs")
							}
							found = append(found, string(key))
							key[0], value[0] = 42, 42
							return true, nil
						})
					})
					if err != nil || !slices.Equal(found, tc.expected) {
						t.Fatalf("order differs: %v %v", found, err)
					}
				})
			}
			for _, tc := range []struct {
				name    string
				options database.ScanOptions
			}{
				{name: "unknown order", options: database.ScanOptions{Order: 255, Limit: 1}},
				{name: "zero limit", options: database.ScanOptions{Order: database.ScanDescending}},
				{name: "long start", options: database.ScanOptions{Order: database.ScanDescending, Start: []byte("large"), Limit: 1}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					visited := false
					err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
						if err := tx.Set(table, []byte("new"), []byte("new")); err != nil {
							return err
						}
						invalid := tx.Scan(table, tc.options, func([]byte, []byte) (bool, error) {
							visited = true
							return true, nil
						})
						if !errors.Is(invalid, database.ErrInvalidTransaction) {
							t.Fatal("invalid scan accepted", invalid)
						}
						return nil
					})
					if !errors.Is(err, database.ErrInvalidTransaction) || visited {
						t.Fatal("ignored invalid scan committed or invoked visitor", err)
					}
				})
			}
			canceled, cancel := context.WithCancel(t.Context())
			defer cancel()
			err = store.Modify(canceled, limits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, []byte("stop"), []byte("stop")); err != nil {
					return err
				}
				return tx.Scan(table, database.ScanOptions{
					Limit: 20,
					Order: database.ScanDescending,
				}, func([]byte, []byte) (bool, error) {
					cancel()
					return true, nil
				})
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was lost", err)
			}
			err = store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
				for _, key := range []string{"new", "stop"} {
					if _, err := tx.Get(table, []byte(key)); !errors.Is(err, database.ErrNotFound) {
						t.Fatal("failed scan committed staged row", err)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			wide := database.TransactionLimits{
				MaxKeyBytes:   8,
				MaxValueBytes: 8,
			}
			err = store.Modify(t.Context(), wide, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, bytes.Repeat([]byte{255}, 8), []byte{1}); err != nil {
					return err
				}
				return tx.Set(table, []byte{255, 254}, []byte("large"))
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, start := range [][]byte{nil, {255, 254}} {
				visited := false
				err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					return tx.Scan(table, database.ScanOptions{
						Start: start,
						Limit: 1,
						Order: database.ScanDescending,
					}, func([]byte, []byte) (bool, error) {
						visited = true
						return true, nil
					})
				})
				if !errors.Is(err, database.ErrRecordTooLarge) || visited {
					t.Fatal("unbounded reverse row reached visitor", err)
				}
			}
		})
	}
}
