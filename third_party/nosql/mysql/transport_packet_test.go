//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"os"
	"testing"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

func TestMTCValuePacketRequirement(t *testing.T) {
	for _, value := range []int{1, 4096, maxF4ValueBytes} {
		if got := valuePacketRequirement(value); got != 2*int64(value)+4096 {
			t.Fatal("missing duplicate value or framing", value, got)
		}
	}
}

func TestMTCValuePacketRealServer(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL fixture required")
	}
	testutil.ConfigureSQLTLS(t)
	if err := testutil.CheckFixtureDatabase(t.Context(), "mysql", dsn, "proofs"); err != nil {
		t.Fatal("wrong isolated fixture")
	}
	admin := new(DB)
	if err := admin.Open(dsn); err != nil {
		t.Fatal("fixture admin unavailable")
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Error(err)
		}
	})
	var original int64
	if err := admin.db.QueryRowContext(t.Context(), "SELECT @@GLOBAL.max_allowed_packet").Scan(&original); err != nil {
		t.Fatal(err)
	}
	// Restore even when an assertion fails. This changes only the dedicated
	// integration server; no application SQL or production source is involved.
	t.Cleanup(func() {
		ctx, cancel := admin.operationContext()
		defer cancel()
		if _, err := admin.db.ExecContext(ctx, "SET GLOBAL max_allowed_packet = ?", original); err != nil {
			t.Error(err)
		}
	})
	const valueBytes = 4096
	required := valuePacketRequirement(valueBytes)
	setGlobal := func(value int64) {
		t.Helper()
		if _, err := admin.db.ExecContext(t.Context(), "SET GLOBAL max_allowed_packet = ?", value); err != nil {
			t.Fatal(err)
		}
	}
	open := func(clientCeiling int) *DB {
		t.Helper()
		parsed, err := mysqlDriver.ParseDSN(dsn)
		if err != nil {
			t.Fatal("invalid fixture DSN")
		}
		parsed.MaxAllowedPacket = clientCeiling
		store := new(DB)
		if err := store.Open(parsed.FormatDSN(), database.WithMaxOpenConns(1)); err != nil {
			t.Fatal("fixture connection unavailable")
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		return store
	}
	check := func(store *DB, success bool) {
		t.Helper()
		if err := store.VerifyValueTransportCapacity(valueBytes); (err == nil) != success {
			t.Fatal("runtime packet admission", success, err)
		}
		connection, err := store.db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		init := &emptyAuthorityInit{db: store, conn: connection}
		err = init.verifyTransportCapacity(t.Context(), valueBytes)
		if closeErr := connection.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if (err == nil) != success {
			t.Fatal("initialization packet admission", success, err)
		}
	}
	setGlobal(required)
	high := open(int(required))
	check(high, true)
	check(open(int(required)-1), false)
	setGlobal(2 * valueBytes)
	check(high, false) // Existing session is sufficient, future sessions are not.
	lowSession := open(int(required))
	check(lowSession, false)
	setGlobal(required)
	check(lowSession, false) // Global corrected; old session remains too small.
	good := open(int(required))
	check(good, true)
	table := []byte("packet_boundary")
	exists, err := good.TableExists(table)
	if err != nil || exists {
		t.Fatal("packet fixture table is not new")
	}
	if err := good.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := good.DeleteTable(table); err != nil {
			t.Error(err)
		}
	})
	value := bytes.Repeat([]byte{1}, valueBytes)
	if err := good.Set(table, []byte("key"), value); err != nil {
		t.Fatal("bounded duplicated-value upsert failed", err)
	}
	if got, swapped, err := good.CmpAndSwap(table, []byte("key"), value, value); err != nil || !swapped || !bytes.Equal(got, value) {
		t.Fatal("bounded CAS failed", err)
	}
}
