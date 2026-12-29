// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestRangeLocalSnapshot(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "range.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			reader, ok := store.(interface {
				ScanRangeContext(context.Context, []byte, database.RangeOptions, func(*database.Entry) error) error
			})
			if !ok {
				t.Fatal("bounded range capability absent")
			}
			table := []byte("range_rows")
			if err := store.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			keys := [][]byte{{1}, {1, 0}, {1, 0, 0}, {1, 0, 2}, {1, 255}, {2}}
			for i, key := range keys {
				if err := store.Set(table, key, []byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.Set(table, []byte{2, 0}, bytes.Repeat([]byte{7}, 4096)); err != nil {
				t.Fatal(err)
			}
			options := database.RangeOptions{First: []byte{1}, Last: []byte{2}, Limit: 10, MaxValueBytes: 1}
			var rows []*database.Entry
			err = reader.ScanRangeContext(t.Context(), table, options, func(entry *database.Entry) error {
				rows = append(rows, entry)
				return nil
			})
			if err != nil || len(rows) != 5 {
				t.Fatalf("range includes foreign value or loses rows: %d, %v", len(rows), err)
			}
			for i, entry := range rows {
				if !bytes.Equal(entry.Bucket, table) || !bytes.Equal(entry.Key, keys[i]) || !bytes.Equal(entry.Value, []byte{byte(i)}) {
					t.Fatalf("binary order or owned row differs at %d", i)
				}
			}
			t.Run("limit-and-owned-inputs", func(t *testing.T) {
				bucket := bytes.Clone(table)
				first, last := []byte{1}, []byte{2}
				bounded := database.RangeOptions{First: first, Last: last, Limit: 2, MaxValueBytes: 1}
				count := 0
				err := reader.ScanRangeContext(t.Context(), bucket, bounded, func(entry *database.Entry) error {
					if !bytes.Equal(entry.Key, keys[count]) {
						t.Fatal("visitor changed selection")
					}
					count++
					first[0], last[0], bucket[0] = 255, 255, 'X'
					entry.Key[0], entry.Value[0], entry.Bucket[0] = 99, 99, 'Y'
					return nil
				})
				if err != nil || count != 2 {
					t.Fatalf("limit or ownership: %d, %v", count, err)
				}
				value, err := store.Get(table, keys[0])
				if err != nil || !bytes.Equal(value, []byte{0}) {
					t.Fatalf("visitor changed persisted data: %v", err)
				}
			})
			t.Run("cancellation-and-visitor-error", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				count := 0
				err := reader.ScanRangeContext(ctx, table, options, func(*database.Entry) error {
					count++
					cancel()
					return nil
				})
				if count != 1 || !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost: %d, %v", count, err)
				}
				failure := errors.New("visitor stopped")
				count = 0
				err = reader.ScanRangeContext(t.Context(), table, options, func(*database.Entry) error {
					count++
					return failure
				})
				if count != 1 || !errors.Is(err, failure) {
					t.Fatalf("visitor error lost: %d, %v", count, err)
				}
			})
			t.Run("invalid-and-oversized", func(t *testing.T) {
				called := false
				visit := func(*database.Entry) error { called = true; return nil }
				invalid := options
				invalid.Last = bytes.Clone(invalid.First)
				if err := reader.ScanRangeContext(t.Context(), table, invalid, visit); err == nil || called {
					t.Fatal("invalid interval reached visitor")
				}
				if err := reader.ScanRangeContext(nil, table, options, visit); err == nil || called {
					t.Fatal("nil context reached visitor")
				}
				if err := reader.ScanRangeContext(t.Context(), table, options, nil); err == nil {
					t.Fatal("nil visitor accepted")
				}
				large := database.RangeOptions{First: []byte{2, 0}, Limit: 1, MaxValueBytes: 1}
				if err := reader.ScanRangeContext(t.Context(), table, large, visit); err == nil || called {
					t.Fatal("oversized value reached visitor")
				}
			})
		})
	}
}
