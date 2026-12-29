// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestContextTimeLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "clock.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseContextTime(t, store, false)
		})
	}
}

func TestContextTimeShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated clock store")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error("cannot close clock store")
				}
			})
			exerciseContextTime(t, store, true)
		})
	}
}

func exerciseContextTime(t *testing.T, store nosql.DB, serverClock bool) {
	exerciseContextTimeWith(t, store, serverClock, store.(database.ContextUpdater).UpdateContext)
}

func exerciseContextTimeWith(t *testing.T, store nosql.DB, serverClock bool, update func(context.Context, *database.Tx) error) {
	t.Helper()
	table, key := []byte("context_clock_contract"), []byte("result")
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	// The wide window isolates transaction semantics from scheduling jitter.
	// It is fixture data, not a clock-skew policy for a deployed CA.
	now := time.Now()
	for _, command := range []database.TxCmd{database.BeforeServerTime, database.AtOrAfterServerTime, database.ServerTimeWindow} {
		t.Run(command.String(), func(t *testing.T) {
			for _, scenario := range []string{"accept", "deny", "zero-boundary", "invalid-window", "cancelled", "expired", "comparison"} {
				t.Run(scenario, func(t *testing.T) {
					original := []byte("original")
					if err := store.Set(table, key, original); err != nil {
						t.Fatal(err)
					}
					op := &database.TxEntry{
						Cmd:          command,
						TimeStart:    now.Add(-time.Hour),
						TimeBoundary: now.Add(time.Hour),
						MaxClockSkew: time.Minute,
					}
					if command == database.AtOrAfterServerTime {
						op.TimeBoundary = now.Add(-time.Hour)
					}
					expected := error(nil)
					switch scenario {
					case "deny":
						op.TimeBoundary = now.Add(-time.Hour)
						if command == database.AtOrAfterServerTime {
							op.TimeBoundary = now.Add(time.Hour)
						}
						expected = database.ErrTimeConditionFailed
					case "zero-boundary":
						op.TimeBoundary = time.Time{}
						expected = database.ErrTimeConditionFailed
					case "invalid-window":
						// Every command must reject an absent boundary. The window also
						// checks its invalid interval and skew in the table below.
						op.TimeBoundary = time.Time{}
						op.TimeStart = now.Add(time.Hour)
						op.MaxClockSkew = 0
						expected = database.ErrTimeConditionFailed
					case "comparison":
						expected = database.ErrCompareFailed
					}
					ctx := t.Context()
					if scenario == "cancelled" {
						cancelled, cancel := context.WithCancel(ctx)
						cancel()
						ctx = cancelled
						expected = context.Canceled
					} else if scenario == "expired" {
						expired, cancel := context.WithDeadline(ctx, now.Add(-time.Hour))
						defer cancel()
						ctx = expired
						expected = context.DeadlineExceeded
					} else if !serverClock {
						expected = database.ErrOpNotSupported
					}
					tx := new(database.Tx)
					// Deliberately write before the predicate to prove rollback of a
					// partial transaction; production guards normally precede writes.
					tx.Set(table, key, []byte("provisional"))
					tx.Get(table, key)
					if scenario == "comparison" {
						tx.Cmp(table, key, []byte("foreign"))
					}
					tx.Operations = append(tx.Operations, op)
					tx.Set(table, key, []byte("committed"))
					err := update(ctx, tx)
					if !errors.Is(err, expected) {
						t.Fatalf("predicate outcome: got %v, want %v", err, expected)
					}
					want := original
					if expected == nil {
						want = []byte("committed")
					} else {
						requireNoUpdateOutputs(t, tx)
					}
					got, err := store.Get(table, key)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("transaction outcome changed: %v", err)
					}
				})
			}
		})
	}
	if !serverClock {
		return
	}
	for _, invalid := range []string{"start-zero", "reversed", "skew-zero", "skew-negative", "not-yet-valid"} {
		t.Run(invalid, func(t *testing.T) {
			if err := store.Set(table, key, []byte("original")); err != nil {
				t.Fatal(err)
			}
			tx := new(database.Tx)
			tx.Set(table, key, []byte("provisional"))
			tx.AssertServerTimeWindow(now.Add(-time.Hour), now.Add(time.Hour), time.Minute)
			op := tx.Operations[1]
			switch invalid {
			case "start-zero":
				op.TimeStart = time.Time{}
			case "reversed":
				op.TimeStart = now.Add(2 * time.Hour)
			case "skew-zero":
				op.MaxClockSkew = 0
			case "skew-negative":
				op.MaxClockSkew = -time.Second
			case "not-yet-valid":
				op.TimeStart = now.Add(time.Minute)
			}
			if err := update(t.Context(), tx); !errors.Is(err, database.ErrTimeConditionFailed) {
				t.Fatalf("invalid window: %v", err)
			}
			requireNoUpdateOutputs(t, tx)
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, []byte("original")) {
				t.Fatalf("invalid window wrote: %v", err)
			}
		})
	}
}
