// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestFixtureRecordLockRefusals(t *testing.T) {
	for _, driver := range []string{"postgresql", "mysql"} {
		t.Run(driver, func(t *testing.T) {
			for _, invalid := range []struct {
				table    string
				key      []byte
				expected []byte
			}{
				{"bad;table", []byte("key"), []byte("active")},
				{"table", nil, []byte("active")},
				{"table", make([]byte, 256), []byte("active")},
				{strings.Repeat("a", 64), []byte("key"), []byte("active")},
				{"table", []byte("key"), nil},
			} {
				lock, err := HoldFixtureRecord(t.Context(), driver, "unused", invalid.table, invalid.key, invalid.expected)
				if lock != nil || !errors.Is(err, ErrInvalidFixture) {
					t.Fatal("invalid record fixture accepted")
				}
			}
			for _, dsn := range []string{"", " \t\n"} {
				lock, err := HoldFixtureRecord(t.Context(), driver, dsn, "records", []byte("key"), []byte("active"))
				if lock != nil || !errors.Is(err, ErrInvalidFixture) {
					t.Fatal("implicit connection accepted")
				}
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := HoldFixtureRecord(canceled, driver, "unused", "records", []byte("key"), []byte("active")); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
			if _, err := HoldFixtureRecord(nil, driver, "unused", "records", []byte("key"), []byte("active")); !errors.Is(err, ErrInvalidFixture) {
				t.Fatal("nil context accepted")
			}
		})
	}
	if _, err := HoldFixtureRecord(t.Context(), "bbolt", "unused", "records", []byte("key"), []byte("active")); !errors.Is(err, database.ErrOpNotSupported) {
		t.Fatal("unsupported record fixture accepted")
	}
}

func TestFixtureRecordLockReal(t *testing.T) {
	for _, backend := range SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			store, err := nosql.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatalf("open isolated store (%T)", err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Errorf("close isolated store (%T)", err)
				}
			})
			var random [8]byte
			if _, err := rand.Read(random[:]); err != nil {
				t.Fatal(err)
			}
			table := "fixture_hold_" + hex.EncodeToString(random[:])
			if err := store.CreateTable([]byte(table)); err != nil {
				t.Fatalf("create isolated table (%T)", err)
			}
			t.Cleanup(func() {
				if err := store.DeleteTable([]byte(table)); err != nil {
					t.Errorf("delete isolated table (%T)", err)
				}
			})
			key := []byte{0, 39, 255}
			if err := store.Set([]byte(table), key, []byte("active")); err != nil {
				t.Fatalf("seed isolated row (%T)", err)
			}
			for _, expectation := range []struct {
				key   []byte
				value []byte
			}{
				{key, []byte("wrong")},
				{[]byte("absent"), []byte("active")},
			} {
				lock, err := HoldFixtureRecord(t.Context(), backend.Name, backend.DSN, table, expectation.key, expectation.value)
				if lock != nil || !errors.Is(err, ErrInvalidFixture) {
					t.Fatalf("mismatched row accepted (%T)", err)
				}
			}
			lock, err := HoldFixtureRecord(t.Context(), backend.Name, backend.DSN, table, key, []byte("active"))
			if err != nil {
				t.Fatalf("hold isolated row (%T)", err)
			}
			t.Cleanup(func() {
				if err := lock.Close(); err != nil {
					t.Errorf("close isolated lock (%T)", err)
				}
			})
			// Connect before starting the cancellation timer, then exercise a
			// real competing write. The held row must prevent its completion.
			err = withFixtureServiceSQL(t.Context(), backend.Name, backend.DSN, func(ctx context.Context, connection *sql.DB) error {
				if err := connection.PingContext(ctx); err != nil {
					return err
				}
				blocked, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
				query := fmt.Sprintf("UPDATE \"%s\" SET nvalue = nvalue WHERE nkey = $1", table)
				if backend.Name == "mysql" {
					query = fmt.Sprintf("UPDATE `%s` SET nvalue = nvalue WHERE nkey = ?", table)
				}
				_, err := connection.ExecContext(blocked, query, key)
				if err == nil || !errors.Is(blocked.Err(), context.DeadlineExceeded) {
					return fmt.Errorf("fixture did not hold competing write: %w", ErrInvalidFixture)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("real contention probe failed (%T)", err)
			}
			var closed sync.WaitGroup
			for range 4 {
				closed.Add(1)
				go func() {
					defer closed.Done()
					if err := lock.Close(); err != nil {
						t.Errorf("concurrent fixture close (%T)", err)
					}
				}()
			}
			closed.Wait()
			if err := store.Set([]byte(table), key, []byte("released")); err != nil {
				t.Fatalf("row remains locked (%T)", err)
			}
			canceled, cancel := context.WithCancel(t.Context())
			second, err := HoldFixtureRecord(canceled, backend.Name, backend.DSN, table, key, []byte("released"))
			if err != nil {
				cancel()
				t.Fatalf("reacquire fixture (%T)", err)
			}
			cancel()
			// pgx forwards the transaction context to Rollback. A canceled
			// rollback therefore reports context.Canceled; Close must preserve
			// that cause while still closing its connection. database/sql may
			// instead already have completed the automatic rollback.
			if err := second.Close(); err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("close canceled transaction (%T; canceled=%t deadline=%t connClosed=%t txClosed=%t)", err,
					errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
					strings.Contains(err.Error(), "conn closed"), strings.Contains(err.Error(), "tx is closed"))
			}
			if err := store.Set([]byte(table), key, []byte("after-cancel")); err != nil {
				t.Fatalf("canceled transaction remains locked (%T)", err)
			}
		})
	}
}
