// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestACMEContextTimeLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "clock.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseACMEContextTime(t, store, false)
		})
	}
}

func TestACMEContextTimeShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated clock store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close clock store")
				}
			})
			exerciseACMEContextTime(t, store, true)
		})
	}
}

type timeContextlessStore struct{ storage.DB }

func exerciseACMEContextTime(t *testing.T, raw storage.DB, serverClock bool) {
	t.Helper()
	table, key := []byte("acme_context_clock"), []byte("result")
	if err := raw.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := raw.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	for _, mode := range []string{"direct", "authority", "missing-capability"} {
		t.Run(mode, func(t *testing.T) {
			owner := raw
			if mode == "authority" {
				owner = &authoritydb.DB{DB: raw}
			}
			if mode == "missing-capability" {
				owner = timeContextlessStore{raw}
			}
			adapter := &DB{db: owner}
			for _, scenario := range []string{"accept", "deny", "cancelled", "schema"} {
				t.Run(scenario, func(t *testing.T) {
					original := []byte("original")
					if err := raw.Set(table, key, original); err != nil {
						t.Fatal(err)
					}
					now := time.Now()
					tx := new(database.Tx)
					tx.Cmp(table, key, original)
					tx.AssertBeforeServerTime(now.Add(time.Hour))
					tx.AssertAtOrAfterServerTime(now.Add(-time.Hour))
					tx.AssertServerTimeWindow(now.Add(-time.Hour), now.Add(time.Hour), time.Minute)
					tx.Set(table, key, []byte("committed"))
					ctx := t.Context()
					expected := error(nil)
					if scenario == "deny" {
						tx.Operations[1].TimeBoundary = now.Add(-time.Hour)
						expected = database.ErrTimeConditionFailed
					}
					if !serverClock || mode == "missing-capability" {
						expected = database.ErrOpNotSupported
					}
					if scenario == "cancelled" {
						cancelled, cancel := context.WithCancel(ctx)
						cancel()
						ctx = cancelled
						expected = context.Canceled
					}
					if scenario == "schema" {
						tx.Operations = append(tx.Operations, &database.TxEntry{Cmd: database.DeleteTable, Bucket: table})
						expected = database.ErrOpNotSupported
					}
					if err := adapter.updateContext(ctx, tx); !errors.Is(err, expected) {
						t.Fatalf("forwarded predicate: got %v, want %v", err, expected)
					}
					want := original
					if expected == nil {
						want = []byte("committed")
					}
					got, err := raw.Get(table, key)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("forwarded transaction changed: %v", err)
					}
				})
			}
		})
	}
}
