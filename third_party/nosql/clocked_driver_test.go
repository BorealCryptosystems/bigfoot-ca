// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestClockedDriverScope(t *testing.T) {
	for _, driver := range []string{"bbolt", "BBOLT", "mysql", "postgresql", "badger", "badgerv1", "badgerv2", "", "unknown"} {
		t.Run("driver-"+driver, func(t *testing.T) {
			scope, unavailable := nosql.DriverScope(driver)
			got, err := nosql.ClockedDriverScope(driver)
			capable := driver == "bbolt" || driver == "BBOLT" || driver == "mysql" || driver == "postgresql"
			if unavailable != nil || !capable {
				if err == nil || got != database.UnavailableTransactions {
					t.Fatal("incapable or omitted driver exposed a clock")
				}
				return
			}
			if err != nil || got != scope {
				t.Fatalf("clock changed transaction scope: %v / %v", got, err)
			}
		})
	}
}

func TestClockedLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			if _, omitted := nosql.DriverScope(driver); omitted != nil {
				if _, err := nosql.ClockedDriverScope(driver); err == nil {
					t.Fatal("omitted local driver exposed a clock")
				}
				return
			}
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "clock.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			_, capable := store.(database.ClockedUpdater)
			if driver != "bbolt" {
				if capable {
					t.Fatal("unqualified local clock became available")
				}
				return
			}
			if !capable {
				t.Fatal("configured local clock is missing from opened handle")
			}
			exerciseClockedUpdate(t, store)
		})
	}
}

func TestClockedShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated clocked store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close isolated clocked store")
				}
			})
			exerciseClockedUpdate(t, store)
		})
	}
}

func exerciseClockedUpdate(t *testing.T, store nosql.DB) {
	updater, ok := store.(database.ClockedUpdater)
	if !ok {
		t.Fatal("clocked update missing from actual handle")
	}
	table, key := []byte("clocked_update_contract"), []byte("record")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	for _, command := range []database.TxCmd{database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow} {
		t.Run(command.String(), func(t *testing.T) {
			for _, accept := range []bool{true, false} {
				original := []byte("original")
				if err := store.Set(table, key, original); err != nil {
					t.Fatal(err)
				}
				// Wide fixture windows isolate atomicity from scheduling jitter;
				// they do not define a deployed clock-skew policy.
				now := time.Now()
				op := &database.TxEntry{
					Cmd:          command,
					TimeStart:    now.Add(-time.Hour),
					TimeBoundary: now.Add(time.Hour),
					MaxClockSkew: time.Minute,
				}
				if command == database.AtOrAfterServerTime {
					op.TimeBoundary = now.Add(-time.Hour)
				}
				if !accept {
					op.TimeBoundary = now.Add(-time.Hour)
					if command == database.AtOrAfterServerTime {
						op.TimeBoundary = now.Add(time.Hour)
					}
				}
				tx := new(database.Tx)
				tx.Cmp(table, key, original)
				tx.Set(table, key, []byte("provisional"))
				tx.Operations = append(tx.Operations, op)
				tx.Set(table, key, []byte("committed"))
				err := updater.UpdateWithClock(tx)
				want := original
				if accept {
					if err != nil {
						t.Fatal(err)
					}
					want = []byte("committed")
				} else if !errors.Is(err, database.ErrTimeConditionFailed) {
					t.Fatalf("time refusal diagnostic: %v", err)
				}
				got, err := store.Get(table, key)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("clocked transaction lost atomicity: %v", err)
				}
			}
		})
	}
}
