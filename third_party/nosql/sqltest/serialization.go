// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqltest

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// A PostgreSQL sequence survives a transaction rollback, so this trigger
// produces one real 40001 and then permits the driver's complete retry.
func CheckSerializationAbort(t *testing.T, newSQLCASTable func(*testing.T, database.DB, database.DB) []byte) {
	t.Helper()
	dsn := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("no isolated PostgreSQL integration database configured")
	}
	direct, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := direct.Close(); err != nil {
			t.Error(err)
		}
	})
	var isolation string
	if err := direct.QueryRow("SHOW transaction_isolation").Scan(&isolation); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(isolation, "serializable") {
		t.Skipf("PostgreSQL isolation is %s; SERIALIZABLE is required", isolation)
	}
	t.Logf("PostgreSQL isolation=%s", isolation)

	store, err := nosql.New("postgresql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	table := newSQLCASTable(t, store, store)
	key := []byte("serialization-retry")
	first := []byte("first")
	second := []byte("second")
	third := []byte("third")
	if err := store.Set(table, key, first); err != nil {
		t.Fatal(err)
	}

	if !fixtureTable.Match(table) || !strings.HasPrefix(string(table), "bigfoot_cas_") {
		t.Fatal("invalid serialization fixture table")
	}
	suffix := strings.TrimPrefix(string(table), "bigfoot_cas_")
	sequence := "bigfoot_ser_seq_" + suffix
	function := "bigfoot_ser_func_" + suffix
	trigger := "bigfoot_ser_trigger"
	for _, statement := range []string{
		fmt.Sprintf("CREATE SEQUENCE %q START WITH 1", sequence),
		fmt.Sprintf(`CREATE FUNCTION %q() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF nextval('%s') = 1 THEN
        RAISE EXCEPTION 'test serialization abort' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END;
$$`, function, sequence),
		fmt.Sprintf("CREATE TRIGGER %q BEFORE UPDATE ON %q FOR EACH ROW EXECUTE FUNCTION %q()", trigger, table, function),
	} {
		if _, err := direct.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			fmt.Sprintf("DROP TRIGGER IF EXISTS %q ON %q", trigger, table),
			fmt.Sprintf("DROP FUNCTION IF EXISTS %q()", function),
			fmt.Sprintf("DROP SEQUENCE IF EXISTS %q", sequence),
		} {
			if _, err := direct.Exec(statement); err != nil {
				t.Error(err)
			}
		}
	})
	assertSequence := func() {
		t.Helper()
		var calls int64
		if err := direct.QueryRow(fmt.Sprintf("SELECT last_value FROM %q", sequence)).Scan(&calls); err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("trigger called %d times, want an aborted and a successful transaction", calls)
		}
	}

	value, swapped, err := store.CmpAndSwap(table, key, first, second)
	if err != nil || !swapped || !bytes.Equal(value, second) {
		t.Fatalf("CAS after a real 40001: value=%q swapped=%v err=%v", value, swapped, err)
	}
	assertSequence()
	if _, err := direct.Exec(fmt.Sprintf("ALTER SEQUENCE %q RESTART WITH 1", sequence)); err != nil {
		t.Fatal(err)
	}

	read := &database.TxEntry{Bucket: table, Key: key, Cmd: database.Get}
	swap := &database.TxEntry{
		Bucket: table, Key: key, Value: third, CmpValue: second, Cmd: database.CmpAndSwap,
	}
	if err := store.Update(&database.Tx{Operations: []*database.TxEntry{read, swap}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.Result, second) || !swap.Swapped || !bytes.Equal(swap.Result, third) {
		t.Fatalf("transaction returned stale results: read=%q swap=%q changed=%v", read.Result, swap.Result, swap.Swapped)
	}
	assertSequence()
	stored, err := store.Get(table, key)
	if err != nil || !bytes.Equal(stored, third) {
		t.Fatalf("retried transaction did not commit exactly once: value=%q err=%v", stored, err)
	}
}
