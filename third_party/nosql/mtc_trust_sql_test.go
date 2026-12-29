//go:build !nomysql && !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestMTCTrustComparisonSQL(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			owner, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("isolated store unavailable")
			}
			t.Cleanup(func() {
				if err := owner.Close(); err != nil {
					t.Error(err)
				}
			})
			capacity, ok := owner.(database.ValueCapacity)
			if !ok {
				t.Fatal("missing value capacity")
			}
			for _, name := range []string{"bigfoot_mtc_generation_v1", "bigfoot_mtc_trust_v1"} {
				t.Run(name, func(t *testing.T) {
					table := []byte(name)
					exists, err := nosql.TableExists(owner, table)
					if err != nil || exists {
						t.Fatal("fixture table already exists or cannot be inspected")
					}
					if err := owner.CreateTable(table); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := owner.DeleteTable(table); err != nil {
							t.Error(err)
						}
					})
					if err := capacity.EnsureValueCapacity(table, database.MaxBoundedGetValueBytes, true); err != nil {
						t.Fatal(err)
					}
					if err := capacity.EnsureValueCapacity(table, database.MaxBoundedGetValueBytes, false); err != nil {
						t.Fatal(err)
					}
					if err := capacity.VerifyValueTransportCapacity(database.MaxBoundedGetValueBytes); err != nil {
						t.Fatal(err)
					}
					keys := []string{"identity", "role", "policy"}
					if name == "bigfoot_mtc_generation_v1" {
						keys = append(keys, "format", "security")
					} else {
						keys = append(keys, "checkpoint", "crl")
					}
					for _, field := range keys {
						key := []byte(field)
						bound, err := database.MTCTrustCompareLimit(table, key)
						if err != nil {
							t.Fatal(err)
						}
						oversized := bytes.Repeat([]byte{1}, bound+1)
						valid := oversized[:bound]
						if _, swapped, err := owner.CmpAndSwap(table, key, nil, oversized); err == nil || swapped {
							t.Fatal("oversized absent-row CAS accepted", field)
						}
						tx := new(database.Tx)
						tx.Cmp(table, key, nil)
						tx.Cas(table, key, oversized)
						if err := owner.Update(tx); err == nil {
							t.Fatal("reserved-row CAS bypassed bound", field)
						}
						if _, err := owner.Get(table, key); !database.IsErrNotFound(err) {
							t.Fatal("rejected insert persisted a row", field)
						}
						// Set deliberately installs malformed persisted data to exercise
						// SQL's bounded locked read, not just input-size validation.
						if err := owner.Set(table, key, oversized); err != nil {
							t.Fatal(err)
						}
						tx = new(database.Tx)
						tx.Cmp(table, key, valid)
						if err := owner.Update(tx); err == nil {
							t.Fatal("oversized comparison row accepted", field)
						}
						if _, swapped, err := owner.CmpAndSwap(table, key, valid, valid); err == nil || swapped {
							t.Fatal("oversized CAS row accepted", field)
						}
						if err := owner.Set(table, key, valid); err != nil {
							t.Fatal(err)
						}
						tx = new(database.Tx)
						tx.Cmp(table, key, valid)
						if err := owner.Update(tx); err != nil {
							t.Fatal("exact boundary comparison refused", field, err)
						}
						if value, swapped, err := owner.CmpAndSwap(table, key, valid, valid); err != nil || !swapped || !bytes.Equal(value, valid) {
							t.Fatal("exact boundary CAS refused", field, err)
						}
					}
					foreign := []byte("foreign")
					tx := new(database.Tx)
					tx.Cmp(table, foreign, nil)
					if err := owner.Update(tx); !errors.Is(err, database.ErrMTCTrustKey) {
						t.Fatal("foreign absent key accepted", err)
					}
					if _, swapped, err := owner.CmpAndSwap(table, foreign, nil, []byte{1}); !errors.Is(err, database.ErrMTCTrustKey) || swapped {
						t.Fatal("foreign CAS accepted", err)
					}
					if _, err := owner.Get(table, foreign); !database.IsErrNotFound(err) {
						t.Fatal("foreign refusal mutated store", err)
					}
				})
			}
		})
	}
}
