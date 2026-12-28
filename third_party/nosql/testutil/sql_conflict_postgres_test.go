//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestDeleteConflictPostgreSQLFixture(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("no isolated PostgreSQL fixture configured")
	}
	store, err := nosql.New("postgresql", dsn)
	if err != nil {
		t.Fatalf("open fixture store (%T)", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatalf("%q", err.Error())
	}
	table := "fixture_delete_" + hex.EncodeToString(random[:])
	if err := store.CreateTable([]byte(table)); err != nil {
		t.Fatalf("%q", err.Error())
	}
	t.Cleanup(func() {
		if err := store.DeleteTable([]byte(table)); err != nil {
			t.Error(err)
		}
	})
	observer, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open fixture observer (%T)", err)
	}
	t.Cleanup(func() {
		if err := observer.Close(); err != nil {
			t.Error(err)
		}
	})
	countResources := func() int {
		t.Helper()
		var count int
		const query = `SELECT
   (SELECT count(*) FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname LIKE 'fixture_del_seq_%')+
   (SELECT count(*) FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.proname LIKE 'fixture_del_fn_%')`
		if err := observer.QueryRowContext(t.Context(), query).Scan(&count); err != nil {
			t.Fatalf("%q", err.Error())
		}
		return count
	}
	before := countResources()
	// Failure after creating the sequence and function must remove both.
	missing, err := NewDeleteConflict(t.Context(), "postgresql", dsn, "missing_fixture_table", []byte("key"))
	if err == nil || missing != nil {
		t.Fatal("missing table accepted")
	}
	if countResources() != before {
		t.Fatal("failed fixture left DDL resources")
	}
	// Exercise the same atomic read/delete operation as the ACME nonce middleware.
	remove := func(key []byte) error {
		transaction := new(database.Tx)
		transaction.Get([]byte(table), key)
		transaction.Del([]byte(table), key)
		return store.Update(transaction)
	}
	key := []byte{0, 39, 255}
	if err := store.Set([]byte(table), key, []byte("original")); err != nil {
		t.Fatalf("%q", err.Error())
	}
	probe, err := NewDeleteConflict(t.Context(), "postgresql", dsn, table, key)
	if err != nil {
		t.Fatalf("%q", err.Error())
	}
	t.Cleanup(func() {
		if err := probe.Close(); err != nil {
			t.Error(err)
		}
	})
	if attempts, err := probe.Attempts(t.Context()); err != nil || attempts != 0 {
		t.Fatal("unexpected initial attempts", err)
	}
	other := []byte("unrelated")
	if err := store.Set([]byte(table), other, []byte("other")); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if err := remove(other); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if attempts, err := probe.Attempts(t.Context()); err != nil || attempts != 0 {
		t.Fatal("unrelated key was intercepted", err)
	}
	if err := remove(key); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if attempts, err := probe.Attempts(t.Context()); err != nil || attempts != 2 {
		t.Fatal("one-shot abort did not cause one retry", err)
	}
	if err := store.Set([]byte(table), key, []byte("preserved")); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if err := probe.Configure(t.Context(), key, AbortEveryDelete); err != nil {
		t.Fatalf("%q", err.Error())
	}
	err = remove(key)
	var sqlState interface{ SQLState() string }
	if !errors.As(err, &sqlState) || sqlState.SQLState() != "40001" {
		t.Fatal("persistent abort did not retain SQL state")
	}
	if value, err := store.Get([]byte(table), key); err != nil || string(value) != "preserved" {
		t.Fatal("failed deletion changed value", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := probe.Configure(canceled, key, AbortFirstDelete); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost")
	}
	if err := probe.Configure(t.Context(), key, 0); !errors.Is(err, ErrInvalidFixture) {
		t.Fatal("invalid mode accepted")
	}
	if err := probe.Release(t.Context()); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if err := remove(key); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("%q", err.Error())
	}
	if err := probe.Close(); err != nil {
		t.Fatal("second close", err)
	}
	if _, err := probe.Attempts(t.Context()); !errors.Is(err, ErrInvalidFixture) {
		t.Fatal("closed fixture accepted an operation")
	}
	if countResources() != before {
		t.Fatal("closed fixture left DDL resources")
	}
}
