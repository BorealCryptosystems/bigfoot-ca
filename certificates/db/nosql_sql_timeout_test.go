// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestBigfootSQLOperationTimeoutConfiguration(t *testing.T) {
	for _, configuration := range []Config{
		{Type: "postgresql", SQLOperationTimeout: "0s"},
		{Type: "mysql", SQLOperationTimeout: "invalid"},
		{Type: "bbolt", SQLOperationTimeout: "1s"},
	} {
		if opened, err := New(&configuration); err == nil {
			if closeErr := opened.Shutdown(); closeErr != nil {
				t.Error(closeErr)
			}
			t.Fatalf("accepted invalid SQL timeout for %s", configuration.Type)
		}
	}
}

func TestBigfootSQLOperationTimeoutConfigurationOpensSQL(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			opened, err := New(&Config{
				Type:                backend.name,
				DataSource:          backend.dsn,
				MaxOpenConns:        2,
				SQLOperationTimeout: "2s",
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := opened.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			wrapped, ok := opened.(*DB)
			if !ok {
				t.Fatalf("unexpected SQL authority store %T", opened)
			}
			pool, ok := wrapped.DB.(interface{ MaxOpenConns() int })
			if !ok || pool.MaxOpenConns() != 2 {
				t.Fatal("SQL pool limit was not applied")
			}
		})
	}
}

func TestBigfootSQLOperationTimeoutOnLockedRow(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			const operationTimeout = 250 * time.Millisecond
			store, err := nosql.New(backend.name, backend.dsn,
				nosql.WithSQLOperationTimeout(operationTimeout))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			table := newSQLCASTable(t, store, store)
			pool, ok := store.(interface{ SetMaxOpenConns(int) })
			if !ok {
				t.Fatal("SQL store does not expose a connection pool limit")
			}
			pool.SetMaxOpenConns(2)
			key := []byte("locked")
			original := []byte("original")
			if err := store.Set(table, key, original); err != nil {
				t.Fatal(err)
			}

			driver := "pgx"
			identifier := `"` + string(table) + `"`
			statement := fmt.Sprintf("UPDATE %s SET nvalue = $1 WHERE nkey = $2", identifier)
			if backend.name == "mysql" {
				driver = "mysql"
				identifier = "`" + string(table) + "`"
				statement = fmt.Sprintf("UPDATE %s SET nvalue = ? WHERE nkey = ?", identifier)
			}
			direct, err := sql.Open(driver, backend.dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := direct.Close(); err != nil {
					t.Error(err)
				}
			})
			locker, err := direct.Begin()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := locker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
					t.Error(err)
				}
			})
			if _, err := locker.Exec(statement, []byte("held"), key); err != nil {
				t.Fatal(err)
			}

			const contenders = 8
			start := make(chan struct{})
			results := make(chan error, contenders)
			var group sync.WaitGroup
			for range contenders {
				group.Add(1)
				go func() {
					defer group.Done()
					<-start
					results <- store.Set(table, key, []byte("unwanted"))
				}()
			}
			started := time.Now()
			close(start)
			group.Wait()
			elapsed := time.Since(started)
			close(results)
			for err := range results {
				if err == nil || (!errors.Is(err, context.DeadlineExceeded) &&
					!strings.Contains(err.Error(), context.DeadlineExceeded.Error())) {
					t.Fatalf("blocked write was not stopped by SQL timeout: err=%v", err)
				}
			}
			if elapsed > 3*time.Second {
				t.Fatalf("blocked write took %v despite %v timeout", elapsed, operationTimeout)
			}
			if err := locker.Rollback(); err != nil {
				t.Fatal(err)
			}
			stored, err := store.Get(table, key)
			if err != nil || (!bytes.Equal(stored, original) &&
				!bytes.Equal(stored, []byte("unwanted"))) {
				t.Fatalf("timed-out write left an invalid row: value=%q err=%v", stored, err)
			}
			if !bytes.Equal(stored, original) {
				t.Log("a timed-out autocommit write became durable after the lock was released")
			}
		})
	}
}

func TestBigfootSQLOperationTimeoutInTransaction(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			for _, operation := range []string{"cmp-and-swap", "update"} {
				t.Run(operation, func(t *testing.T) {
					const operationTimeout = 300 * time.Millisecond
					store, err := nosql.New(backend.name, backend.dsn,
						nosql.WithSQLOperationTimeout(operationTimeout))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := store.Close(); err != nil {
							t.Error(err)
						}
					})
					pool, ok := store.(interface{ SetMaxOpenConns(int) })
					if !ok {
						t.Fatal("SQL store does not expose a connection pool limit")
					}
					pool.SetMaxOpenConns(2)
					table := newSQLCASTable(t, store, store)
					key := []byte("locked-transaction")
					original := []byte("original")
					replacement := []byte("replacement")
					if err := store.Set(table, key, original); err != nil {
						t.Fatal(err)
					}

					driver := "pgx"
					statement := fmt.Sprintf("UPDATE %q SET nvalue = $1 WHERE nkey = $2", table)
					if backend.name == "mysql" {
						driver = "mysql"
						statement = fmt.Sprintf("UPDATE `%s` SET nvalue = ? WHERE nkey = ?", table)
					}
					direct, err := sql.Open(driver, backend.dsn)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := direct.Close(); err != nil {
							t.Error(err)
						}
					})
					locker, err := direct.Begin()
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := locker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
							t.Error(err)
						}
					})
					if _, err := locker.Exec(statement, []byte("held"), key); err != nil {
						t.Fatal(err)
					}

					attempt := func() error {
						if operation == "cmp-and-swap" {
							_, _, err := store.CmpAndSwap(table, key, original, replacement)
							return err
						}
						return store.Update(&database.Tx{Operations: []*database.TxEntry{
							{Bucket: table, Key: key, Cmd: database.Get},
							{Bucket: table, Key: key, Value: replacement, Cmd: database.Set},
						}})
					}
					started := time.Now()
					err = attempt()
					elapsed := time.Since(started)
					if err == nil || (!errors.Is(err, context.DeadlineExceeded) &&
						!strings.Contains(err.Error(), context.DeadlineExceeded.Error())) {
						t.Fatalf("locked transaction was not stopped by deadline: %v", err)
					}
					if elapsed > 3*time.Second {
						t.Fatalf("locked transaction took %v despite %v timeout", elapsed, operationTimeout)
					}
					if err := locker.Rollback(); err != nil {
						t.Fatal(err)
					}
					stored, err := store.Get(table, key)
					if err != nil || !bytes.Equal(stored, original) {
						t.Fatalf("timed-out transaction changed row: value=%q err=%v", stored, err)
					}
					if err := attempt(); err != nil {
						t.Fatalf("transaction did not recover after unlock: %v", err)
					}
					stored, err = store.Get(table, key)
					if err != nil || !bytes.Equal(stored, replacement) {
						t.Fatalf("recovered transaction did not commit: value=%q err=%v", stored, err)
					}
				})
			}
		})
	}
}
