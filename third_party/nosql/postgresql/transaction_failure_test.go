//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Terminate only the connection opened by this test, after a real uncommitted
// write. Neither the callback nor its external effects may be retried.
func TestAtomicSQLConnectionLoss(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		if target.Name != "postgresql" {
			continue
		}
		store, killer := &DB{}, &DB{}
		if err := store.Open(target.DSN); err != nil {
			t.Fatal("fixture connection failed")
		}
		defer store.Close()
		if err := killer.Open(target.DSN); err != nil {
			t.Fatal("fault connection failed")
		}
		defer killer.Close()
		store.db.SetMaxOpenConns(1)
		table := []byte("atomic_loss_" + uuid.New().String()[:8])
		limits := database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 2 << 20}
		if err := store.EnsureTransactionCapacity(table, limits, true); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := store.DeleteTable(table); err != nil {
				t.Error("fixture cleanup failed")
			}
		}()
		var connection int64
		if err := store.db.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&connection); err != nil {
			t.Fatal(err)
		}
		calls := 0
		err := store.Modify(t.Context(), limits, func(tx database.WriteTransaction) error {
			calls++
			if err := tx.Set(table, []byte("pending"), []byte("never committed")); err != nil {
				return err
			}
			_, err := killer.db.ExecContext(t.Context(), "SELECT pg_terminate_backend($1)", connection)
			return err
		})
		if err == nil || calls != 1 {
			t.Fatal("connection loss accepted or callback replayed")
		}
		if err := killer.View(t.Context(), limits, func(tx database.ReadTransaction) error {
			_, err := tx.Get(table, []byte("pending"))
			if !database.IsErrNotFound(err) {
				t.Fatal("interrupted write persisted", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
