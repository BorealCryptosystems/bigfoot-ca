// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestAtomicScanRange(t *testing.T) {
	for _, driver := range []string{nosql.BBoltDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			table := []byte("records")
			store := atomicScanStore(t, driver, table)
			if store == nil {
				return
			}
			wide := database.TransactionLimits{
				MaxKeyBytes:   8,
				MaxValueBytes: 8,
			}
			err := store.Modify(t.Context(), wide, func(tx database.WriteTransaction) error {
				if err := tx.CreateTable(table); err != nil {
					return err
				}
				for _, row := range [][2]string{{"aaaa", "x"}, {"bb", "bb"}, {"bc", "bc"}, {"d", "oversize"}, {"ffff", "x"}} {
					if err := tx.Set(table, []byte(row[0]), []byte(row[1])); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			limits := database.TransactionLimits{
				MaxKeyBytes:   3,
				MaxValueBytes: 3,
			}
			for _, tc := range []struct {
				name     string
				first    string
				last     string
				start    string
				order    database.ScanOrder
				limit    int
				expected []string
			}{
				{
					name:     "ascending",
					first:    "b",
					last:     "d",
					limit:    9,
					expected: []string{"bb", "bc"},
				},
				{
					name:     "descending",
					first:    "b",
					last:     "d",
					order:    database.ScanDescending,
					limit:    9,
					expected: []string{"bc", "bb"},
				},
				{
					name:     "ascending clamped",
					first:    "b",
					last:     "d",
					start:    "a",
					limit:    9,
					expected: []string{"bb", "bc"},
				},
				{
					name:     "descending clamped",
					first:    "b",
					last:     "d",
					start:    "z",
					order:    database.ScanDescending,
					limit:    9,
					expected: []string{"bc", "bb"},
				},
				{
					name:     "exclusive end",
					first:    "b",
					last:     "bc",
					start:    "bc",
					order:    database.ScanDescending,
					limit:    9,
					expected: []string{"bb"},
				},
				{
					name:     "inclusive first",
					first:    "bb",
					last:     "bc",
					limit:    9,
					expected: []string{"bb"},
				},
				{
					name:  "above end",
					first: "b",
					last:  "d",
					start: "d",
					limit: 9,
				},
				{
					name:  "below first",
					first: "b",
					last:  "d",
					start: "a",
					order: database.ScanDescending,
					limit: 9,
				},
				{
					name:  "gap",
					first: "bd",
					last:  "c",
					limit: 9,
				},
				{
					name:  "gap reverse",
					first: "bd",
					last:  "c",
					order: database.ScanDescending,
					limit: 9,
				},
				{
					name:     "first only",
					first:    "b",
					limit:    2,
					expected: []string{"bb", "bc"},
				},
				{
					name:     "last only",
					last:     "d",
					order:    database.ScanDescending,
					limit:    2,
					expected: []string{"bc", "bb"},
				},
				{
					name:     "cursor within",
					first:    "b",
					last:     "d",
					start:    "bc",
					limit:    9,
					expected: []string{"bc"},
				},
				{
					name:     "cursor within reverse",
					first:    "b",
					last:     "d",
					start:    "bb",
					order:    database.ScanDescending,
					limit:    9,
					expected: []string{"bb"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					first, last := []byte(tc.first), []byte(tc.last)
					var found []string
					err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						return tx.Scan(table, database.ScanOptions{
							First: first,
							Last:  last,
							Start: []byte(tc.start),
							Order: tc.order,
							Limit: tc.limit,
						}, func(key, value []byte) (bool, error) {
							if !bytes.Equal(key, value) {
								t.Fatal("foreign or changed row")
							}
							found = append(found, string(key))
							// A visitor cannot widen the already selected interval.
							clear(first)
							for i := range last {
								last[i] = 255
							}
							return true, nil
						})
					})
					if err != nil || !slices.Equal(found, tc.expected) {
						t.Fatalf("bounded scan = %v, %v; want %v", found, err, tc.expected)
					}
				})
			}
			for _, bounds := range [][2]string{{"b", "b"}, {"d", "b"}, {"long", "z"}, {"b", "long"}} {
				err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
					if err := tx.Set(table, []byte("new"), []byte("new")); err != nil {
						return err
					}
					err := tx.Scan(table, database.ScanOptions{
						First: []byte(bounds[0]),
						Last:  []byte(bounds[1]),
						Limit: 9,
					}, func([]byte, []byte) (bool, error) {
						t.Fatal("invalid range reached visitor")
						return false, nil
					})
					if !errors.Is(err, database.ErrInvalidTransaction) {
						t.Fatal("invalid range accepted", err)
					}
					return nil
				})
				if !errors.Is(err, database.ErrInvalidTransaction) {
					t.Fatal("ignored error permitted commit", err)
				}
			}
			for _, bounds := range [][2]string{{"d", "e"}, {"f", "z"}} {
				for _, order := range []database.ScanOrder{database.ScanAscending, database.ScanDescending} {
					err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						return tx.Scan(table, database.ScanOptions{
							First: []byte(bounds[0]),
							Last:  []byte(bounds[1]),
							Order: order,
							Limit: 9,
						}, func([]byte, []byte) (bool, error) {
							t.Fatal("oversized row reached visitor")
							return false, nil
						})
					})
					if !errors.Is(err, database.ErrRecordTooLarge) {
						t.Fatal("range bypassed record limit", err)
					}
				}
			}
			if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
				_, err := tx.Get(table, []byte("new"))
				if !errors.Is(err, database.ErrNotFound) {
					t.Fatal("invalid scan committed staged row", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
