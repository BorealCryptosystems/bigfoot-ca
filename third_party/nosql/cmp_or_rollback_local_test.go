// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestLocalCmpOrRollback(t *testing.T) {
	for _, driver := range []string{BBoltDriver, BadgerV1Driver, BadgerV2Driver} {
		t.Run(driver, func(t *testing.T) {
			location := filepath.Join(t.TempDir(), "store")
			var opts []Option
			if driver != BBoltDriver {
				if err := os.MkdirAll(location, 0700); err != nil {
					t.Fatal(err)
				}
				opts = append(opts, WithValueDir(location))
			}
			db, err := New(driver, location, opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := db.Close(); err != nil {
					t.Error(err)
				}
			})

			bucket := []byte("cmp-rollback")
			if err := db.CreateTable(bucket); err != nil {
				t.Fatal(err)
			}
			fixed := []byte("fixed")
			original := []byte("original")
			if err := db.Set(bucket, fixed, original); err != nil {
				t.Fatal(err)
			}

			t.Run("mismatch_rolls_back_prior_write", func(t *testing.T) {
				prior := []byte("prior")
				after := []byte("after")
				tx := new(database.Tx)
				tx.Set(bucket, prior, []byte("temporary"))
				tx.Cmp(bucket, fixed, []byte("wrong"))
				tx.Set(bucket, after, []byte("unreachable"))
				if err := db.Update(tx); !errors.Is(err, database.ErrCompareFailed) {
					t.Fatalf("comparison error = %v", err)
				}
				for _, key := range [][]byte{prior, after} {
					if _, err := db.Get(bucket, key); !database.IsErrNotFound(err) {
						t.Fatalf("key %q survived rollback: %v", key, err)
					}
				}
				got, err := db.Get(bucket, fixed)
				if err != nil || !bytes.Equal(got, original) {
					t.Fatalf("fixed value = %q, %v", got, err)
				}
			})

			t.Run("matching_and_missing_preconditions_commit", func(t *testing.T) {
				fresh := []byte("fresh")
				tx := new(database.Tx)
				tx.Cmp(bucket, fixed, original)
				tx.Cmp(bucket, fresh, nil)
				tx.Set(bucket, fresh, []byte("committed"))
				if err := db.Update(tx); err != nil {
					t.Fatal(err)
				}
				got, err := db.Get(bucket, fresh)
				if err != nil || !bytes.Equal(got, []byte("committed")) {
					t.Fatalf("fresh value = %q, %v", got, err)
				}
			})

			t.Run("empty_value_is_not_missing", func(t *testing.T) {
				empty := []byte("empty")
				if err := db.Set(bucket, empty, []byte{}); err != nil {
					t.Fatal(err)
				}
				if _, swapped, err := db.CmpAndSwap(bucket, empty, nil, []byte("incorrect")); err != nil || swapped {
					t.Fatalf("absent CAS accepted present empty value: swapped=%v err=%v", swapped, err)
				}
				tx := new(database.Tx)
				tx.Cmp(bucket, empty, nil)
				if err := db.Update(tx); !errors.Is(err, database.ErrCompareFailed) {
					t.Fatalf("empty value treated as absent: %v", err)
				}
				missing := []byte("missing-empty")
				if _, swapped, err := db.CmpAndSwap(bucket, missing, []byte{}, []byte("incorrect")); err != nil || swapped {
					t.Fatalf("empty CAS accepted missing key: swapped=%v err=%v", swapped, err)
				}
				tx = new(database.Tx)
				tx.Cmp(bucket, missing, []byte{})
				if err := db.Update(tx); !errors.Is(err, database.ErrCompareFailed) {
					t.Fatalf("missing key treated as empty: %v", err)
				}
				for _, check := range []struct {
					key      []byte
					expected []byte
					wantSwap bool
				}{
					{key: empty, expected: nil},
					{key: missing, expected: []byte{}},
					{key: empty, expected: []byte{}, wantSwap: true},
				} {
					entry := &database.TxEntry{
						Bucket: bucket, Key: check.key, Cmd: database.CmpAndSwap,
						CmpValue: check.expected, Value: []byte("transaction-updated"),
					}
					if err := db.Update(&database.Tx{Operations: []*database.TxEntry{entry}}); err != nil || entry.Swapped != check.wantSwap {
						t.Fatalf("transaction CAS on %q: swapped=%v err=%v", check.key, entry.Swapped, err)
					}
				}
				if _, swapped, err := db.CmpAndSwap(bucket, empty, []byte("transaction-updated"), []byte("updated")); err != nil || !swapped {
					t.Fatalf("matching CAS rejected present value: swapped=%v err=%v", swapped, err)
				}
				if got, err := db.Get(bucket, empty); err != nil || !bytes.Equal(got, []byte("updated")) {
					t.Fatalf("empty key changed unexpectedly: value=%q err=%v", got, err)
				}
			})

			t.Run("concurrent_reservation_has_one_winner", func(t *testing.T) {
				key := []byte("contended")
				start := make(chan struct{})
				var wait sync.WaitGroup
				results := make(chan error, 2)
				for _, value := range []string{"one", "two"} {
					wait.Add(1)
					go func(value string) {
						defer wait.Done()
						<-start
						tx := new(database.Tx)
						tx.Cmp(bucket, key, nil)
						tx.Set(bucket, key, []byte(value))
						results <- db.Update(tx)
					}(value)
				}
				close(start)
				wait.Wait()
				close(results)
				winners := 0
				for err := range results {
					if err == nil {
						winners++
					}
				}
				if winners != 1 {
					t.Fatalf("committed reservations = %d, want 1", winners)
				}
				got, err := db.Get(bucket, key)
				if err != nil || !bytes.Equal(got, []byte("one")) &&
					!bytes.Equal(got, []byte("two")) {
					t.Fatalf("reserved value = %q, %v", got, err)
				}
			})
		})
	}
}
