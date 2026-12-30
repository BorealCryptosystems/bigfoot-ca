// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestAtomicSQLConfirmedAbort(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			_, first, table := contractStore(t, target.Name, target.DSN)
			second, err := nosql.New(target.Name, target.DSN)
			if err != nil {
				t.Fatal("open second connection")
			}
			t.Cleanup(func() { _ = second.Close() })
			stores := []database.AtomicStore{first, second.(database.AtomicStore)}
			key := []byte("same-decision")
			if err := first.Modify(t.Context(), contractLimits, func(tx database.WriteTransaction) error {
				return tx.Set(table, key, []byte("base"))
			}); err != nil {
				t.Fatal("seed decision")
			}
			ready := make(chan struct{}, 2)
			release := make(chan struct{})
			results := make(chan error, 2)
			var calls atomic.Int32
			var workers sync.WaitGroup
			for i, store := range stores {
				workers.Go(func() {
					results <- store.Modify(t.Context(), contractLimits, func(tx database.WriteTransaction) error {
						calls.Add(1)
						value, err := tx.Get(table, key)
						ready <- struct{}{}
						<-release
						if err != nil {
							return err
						}
						if string(value) != "base" {
							t.Error("concurrent callbacks did not share the base")
						}
						if err := tx.Set(table, []byte{byte('a' + i)}, []byte("tentative")); err != nil {
							return err
						}
						return tx.Set(table, key, []byte{byte('a' + i)})
					})
				})
			}
			<-ready
			<-ready
			close(release)
			workers.Wait()
			close(results)
			var committed, aborted int
			for err := range results {
				if err == nil {
					committed++
				} else if errors.Is(err, database.ErrTransactionAborted) {
					aborted++
				} else {
					t.Error("contention lacked confirmed-abort classification")
				}
			}
			if committed != 1 || aborted != 1 || calls.Load() != 2 {
				t.Fatal("callbacks were replayed or contention was not resolved", committed, aborted, calls.Load())
			}
			if err := first.View(t.Context(), contractLimits, func(tx database.ReadTransaction) error {
				winner, err := tx.Get(table, key)
				if err != nil {
					return err
				}
				for _, candidate := range []byte{'a', 'b'} {
					_, err := tx.Get(table, []byte{candidate})
					if string(winner) == string([]byte{candidate}) {
						if err != nil {
							return err
						}
					} else if !database.IsErrNotFound(err) {
						t.Fatal("aborted transaction leaked its tentative write")
					}
				}
				return nil
			}); err != nil {
				t.Fatal("verify committed decision")
			}
		})
	}
}
