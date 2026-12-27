// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestAtomicPrefix(t *testing.T) {
	for _, driver := range []string{nosql.BBoltDriver, nosql.BadgerV1Driver, nosql.BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			table := []byte("records")
			store := atomicScanStore(t, driver, table)
			if store == nil {
				return
			}
			value := bytes.Repeat([]byte("payload"), 1171)
			initial := database.TransactionLimits{MaxKeyBytes: 8, MaxValueBytes: len(value)}
			if err := store.Modify(t.Context(), initial, func(tx database.WriteTransaction) error {
				if err := tx.CreateTable(table); err != nil {
					return err
				}
				if err := tx.Set(table, []byte("large"), value); err != nil {
					return err
				}
				if err := tx.Set(table, []byte("short"), []byte("abc")); err != nil {
					return err
				}
				return tx.Set(table, []byte("empty"), []byte{})
			}); err != nil {
				t.Fatal(err)
			}
			limits := database.TransactionLimits{MaxKeyBytes: 8, MaxValueBytes: 8}
			for _, tc := range []struct {
				name, key string
				limit     int
				length    int64
				prefix    []byte
			}{
				{"zero-prefix", "large", 0, int64(len(value)), []byte{}},
				{"large-prefix", "large", 8, int64(len(value)), value[:8]},
				{"exact", "short", 3, 3, []byte("abc")},
				{"shorter-value", "short", 8, 3, []byte("abc")},
				{"empty", "empty", 8, 0, []byte{}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var owned []byte
					if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						data, length, err := tx.GetPrefix(table, []byte(tc.key), tc.limit)
						if err != nil {
							return err
						}
						if data == nil || length != tc.length || !bytes.Equal(data, tc.prefix) {
							return errors.New("prefix or length changed")
						}
						owned = data
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					if len(owned) > 0 {
						owned[0] ^= 1
					}
					if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						data, length, err := tx.GetPrefix(table, []byte(tc.key), tc.limit)
						if err != nil {
							return err
						}
						if length != tc.length || !bytes.Equal(data, tc.prefix) {
							return errors.New("caller mutated stored prefix")
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				})
			}
			t.Run("whole-value-remains-bounded", func(t *testing.T) {
				err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					_, err := tx.Get(table, []byte("large"))
					return err
				})
				if !errors.Is(err, database.ErrRecordTooLarge) {
					t.Fatalf("whole-value limit weakened: %v", err)
				}
			})
			t.Run("missing-key", func(t *testing.T) {
				err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					data, length, err := tx.GetPrefix(table, []byte("missing"), 8)
					if !database.IsErrNotFound(err) || data != nil || length != 0 {
						return errors.New("absence contract changed")
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			})
			for _, tc := range []struct {
				name       string
				table, key []byte
				limit      int
				want       error
			}{
				{"negative", table, []byte("large"), -1, database.ErrInvalidTransaction},
				{"over-prefix-bound", table, []byte("large"), 9, database.ErrInvalidTransaction},
				{"empty-key", table, nil, 1, database.ErrInvalidTransaction},
				{"long-key", table, []byte("123456789"), 1, database.ErrInvalidTransaction},
				{"missing-table", []byte("missing"), []byte("large"), 1, database.ErrTableNotFound},
			} {
				t.Run(tc.name, func(t *testing.T) {
					err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
						if err := tx.Set(table, []byte("abort"), []byte("x")); err != nil {
							return err
						}
						// Deliberately ignored to exercise the commit safeguard on a real store.
						_, _, _ = tx.GetPrefix(tc.table, tc.key, tc.limit)
						return nil
					})
					if !errors.Is(err, tc.want) {
						t.Fatalf("lost refusal cause: %v", err)
					}
					if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
						_, _, err := tx.GetPrefix(table, []byte("abort"), 0)
						if !database.IsErrNotFound(err) {
							return errors.New("invalid prefix operation committed")
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				})
			}
			t.Run("cancel-rolls-back", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				err := store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
					if err := tx.Set(table, []byte("cancel"), []byte("x")); err != nil {
						return err
					}
					cancel()
					_, _, err := tx.GetPrefix(table, []byte("large"), 1)
					return err
				})
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost: %v", err)
				}
				if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error {
					_, _, err := tx.GetPrefix(table, []byte("cancel"), 0)
					if !database.IsErrNotFound(err) {
						return errors.New("canceled prefix operation committed")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			})
			t.Run("closed-transaction", func(t *testing.T) {
				var ended database.ReadTransaction
				if err := store.View(t.Context(), limits, func(tx database.ReadTransaction) error { ended = tx; return nil }); err != nil {
					t.Fatal(err)
				}
				if _, _, err := ended.GetPrefix(table, []byte("large"), 1); !errors.Is(err, database.ErrTransactionClosed) {
					t.Fatalf("closed transaction usable: %v", err)
				}
			})
		})
	}
}
