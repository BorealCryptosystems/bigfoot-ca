// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestAtomicSQLTransactionClock(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			_, store, table := contractStore(t, target.Name, target.DSN)
			var escaped database.TransactionClock
			var first time.Time
			err := store.Modify(t.Context(), contractLimits, func(tx database.WriteTransaction) error {
				clock, ok := tx.(database.TransactionClock)
				if !ok {
					t.Fatal("transaction clock unavailable")
				}
				escaped = clock
				var err error
				first, err = clock.ServerNow()
				if err != nil {
					return err
				}
				// Distinguish a wall clock from PostgreSQL transaction-start time.
				time.Sleep(10 * time.Millisecond)
				second, err := clock.ServerNow()
				if err != nil {
					return err
				}
				if first.IsZero() || !second.After(first) || first.Location() != time.UTC || second.Location() != time.UTC {
					t.Fatal("wrong server clock semantics")
				}
				return tx.Set(table, []byte("clock"), []byte(first.Format(time.RFC3339Nano)))
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := escaped.ServerNow(); !errors.Is(err, database.ErrTransactionClosed) {
				t.Fatal("escaped clock remained usable", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			err = store.Modify(ctx, contractLimits, func(tx database.WriteTransaction) error {
				if err := tx.Set(table, []byte("cancelled"), []byte("must rollback")); err != nil {
					return err
				}
				cancel()
				_, _ = tx.(database.TransactionClock).ServerNow()
				return nil // Ignoring the failed clock cannot permit a commit.
			})
			cancel()
			if !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled clock committed", err)
			}
			err = store.View(t.Context(), contractLimits, func(tx database.ReadTransaction) error {
				if _, err := tx.Get(table, []byte("cancelled")); !database.IsErrNotFound(err) {
					t.Fatal("cancelled write persisted", err)
				}
				now, err := tx.(database.TransactionClock).ServerNow()
				if err == nil && now.Before(first) {
					t.Fatal("clock moved backwards")
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
