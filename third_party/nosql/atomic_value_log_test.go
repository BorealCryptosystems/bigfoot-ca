// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestAtomicValueLogBounds(t *testing.T) {
	for _, driver := range []string{"badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			table := []byte("records")
			store := atomicScanStore(t, driver, table)
			if store == nil {
				t.Skip("driver omitted")
			}
			limit := 2 << 20
			for _, size := range []int{limit, limit + 1, 2 * limit} {
				value := bytes.Repeat([]byte{0x5a}, size)
				key := bytes.Repeat([]byte{'k'}, 1024)
				if err := store.Modify(t.Context(), database.TransactionLimits{MaxKeyBytes: len(key), MaxValueBytes: size}, func(tx database.WriteTransaction) error {
					return tx.Set(table, key, value)
				}); err != nil {
					t.Fatal(err)
				}
				limits := database.TransactionLimits{MaxKeyBytes: len(key), MaxValueBytes: limit}
				err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					got, err := tx.Get(table, key)
					if err == nil && !bytes.Equal(got, value) {
						t.Fatal("whole value changed")
					}
					return err
				})
				if size > limit && !errors.Is(err, database.ErrRecordTooLarge) || size == limit && err != nil {
					t.Fatalf("Get at %d: %v", size, err)
				}
				err = store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					return tx.Scan(table, database.ScanOptions{Limit: 1}, func(_, got []byte) (bool, error) {
						if !bytes.Equal(got, value) {
							t.Fatal("scan value changed")
						}
						return false, nil
					})
				})
				if size > limit && !errors.Is(err, database.ErrRecordTooLarge) || size == limit && err != nil {
					t.Fatalf("Scan at %d: %v", size, err)
				}
				// Prefix reads intentionally accept a larger stored value. The
				// contract bounds the returned copy, not native engine I/O.
				for _, prefixSize := range []int{0, 8} {
					if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						got, total, err := tx.GetPrefix(table, key, prefixSize)
						if err == nil && (total != int64(size) || !bytes.Equal(got, value[:prefixSize])) {
							t.Fatal("prefix or exact length changed")
						}
						return err
					}); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}
