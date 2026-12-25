// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqltest

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
)

func CheckIncompatibleTable(t *testing.T, engine, dsn string) {
	t.Helper()
	store, err := nosql.New(engine, dsn)
	if err != nil {
		t.Fatal("opening isolated SQL store failed")
	}
	defer store.Close()
	driver := engine
	if driver == "postgresql" {
		driver = "pgx"
	}
	direct, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal("opening direct SQL connection failed")
	}
	t.Cleanup(func() {
		if err := direct.Close(); err != nil {
			t.Error(err)
		}
	})
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "bigfoot_schema_" + hex.EncodeToString(suffix[:])
	var create, drop string
	if engine == "mysql" {
		create = fmt.Sprintf("CREATE TABLE `%s` (nkey VARBINARY(255), nvalue BLOB)", name)
		drop = fmt.Sprintf("DROP TABLE `%s`", name)
	} else {
		create = fmt.Sprintf("CREATE TABLE \"%s\" (nkey BYTEA, nvalue BYTEA)", name)
		drop = fmt.Sprintf("DROP TABLE \"%s\"", name)
	}
	if _, err := direct.Exec(create); err != nil {
		t.Fatal("creating malformed SQL test table failed")
	}
	t.Cleanup(func() {
		if _, err := direct.Exec(drop); err != nil {
			t.Errorf("removing malformed SQL test table: %v", err)
		}
	})
	if err := store.CreateTable([]byte(name)); err == nil || !strings.Contains(err.Error(), "incompatible SQL table") {
		t.Fatalf("table without primary key was accepted or misdiagnosed: %v", err)
	}
	if engine == "postgresql" {
		unloggedName := name + "_unlogged"
		createUnlogged := fmt.Sprintf(
			"CREATE UNLOGGED TABLE \"%s\" (nkey BYTEA PRIMARY KEY, nvalue BYTEA)",
			unloggedName)
		if _, err := direct.Exec(createUnlogged); err != nil {
			t.Fatal("creating unlogged SQL test table failed")
		}
		t.Cleanup(func() {
			if _, err := direct.Exec(fmt.Sprintf("DROP TABLE \"%s\"", unloggedName)); err != nil {
				t.Errorf("removing unlogged SQL test table: %v", err)
			}
		})
		if err := store.CreateTable([]byte(unloggedName)); err == nil ||
			!strings.Contains(err.Error(), "permanent table is required") {
			t.Fatalf("unlogged SQL table was accepted: %v", err)
		}
		notNullName := name + "_value_not_null"
		createNotNull := fmt.Sprintf(
			"CREATE TABLE \"%s\" (nkey BYTEA PRIMARY KEY, nvalue BYTEA NOT NULL)",
			notNullName)
		if _, err := direct.Exec(createNotNull); err != nil {
			t.Fatal("creating non-null SQL value test table failed")
		}
		t.Cleanup(func() {
			if _, err := direct.Exec(fmt.Sprintf("DROP TABLE \"%s\"", notNullName)); err != nil {
				t.Errorf("removing non-null SQL value test table: %v", err)
			}
		})
		if err := store.CreateTable([]byte(notNullName)); err == nil ||
			!strings.Contains(err.Error(), "incompatible SQL table") {
			t.Fatalf("non-null SQL value was accepted: %v", err)
		}
	}
	if engine == "mysql" {
		engineName := name + "_engine"
		createEngine := fmt.Sprintf("CREATE TABLE `%s` (nkey VARBINARY(255), nvalue BLOB, PRIMARY KEY (nkey)) ENGINE=MyISAM", engineName)
		dropEngine := fmt.Sprintf("DROP TABLE `%s`", engineName)
		if _, err := direct.Exec(createEngine); err != nil {
			t.Fatal("creating non-transactional SQL test table failed")
		}
		t.Cleanup(func() {
			if _, err := direct.Exec(dropEngine); err != nil {
				t.Errorf("removing non-transactional SQL test table: %v", err)
			}
		})
		if err := store.CreateTable([]byte(engineName)); err == nil || !strings.Contains(err.Error(), "InnoDB") {
			t.Fatalf("non-transactional SQL table was accepted or misdiagnosed: %v", err)
		}
	}
}

func CheckWidenedMySQLTable(t *testing.T, dsn string) {
	t.Helper()
	store, err := nosql.New("mysql", dsn)
	if err != nil {
		t.Fatal("opening isolated MySQL store failed")
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	direct, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal("opening direct MySQL connection failed")
	}
	t.Cleanup(func() {
		if err := direct.Close(); err != nil {
			t.Error(err)
		}
	})
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte("v"), 70*1024)
	for _, columnType := range []string{"MEDIUMBLOB", "LONGBLOB"} {
		t.Run(columnType, func(t *testing.T) {
			name := "bigfoot_widened_" + hex.EncodeToString(suffix[:]) + "_" + strings.ToLower(columnType)
			create := fmt.Sprintf("CREATE TABLE `%s` (nkey VARBINARY(512) NOT NULL, nvalue %s NULL, PRIMARY KEY (nkey)) ENGINE=InnoDB", name, columnType)
			if _, err := direct.Exec(create); err != nil {
				t.Fatal("creating widened MySQL table failed")
			}
			t.Cleanup(func() {
				if _, err := direct.Exec("DROP TABLE `" + name + "`"); err != nil {
					t.Errorf("removing widened MySQL table: %v", err)
				}
			})
			table := []byte(name)
			if err := store.CreateTable(table); err != nil {
				t.Fatalf("widened MySQL table was rejected: %v", err)
			}
			key := []byte("key")
			if _, swapped, err := store.CmpAndSwap(table, key, nil, value); err != nil || !swapped {
				t.Fatalf("CAS on widened MySQL table failed: swapped=%v err=%v", swapped, err)
			}
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, value) {
				t.Fatalf("widened MySQL value changed: %v", err)
			}
		})
	}
}

func CheckNullValue(t *testing.T, engine, dsn string) {
	t.Helper()
	store, err := nosql.New(engine, dsn)
	if err != nil {
		t.Fatal("opening isolated SQL store failed")
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "bigfoot_null_" + hex.EncodeToString(suffix[:])
	if err := store.CreateTable([]byte(name)); err != nil {
		t.Fatal("creating isolated SQL table failed")
	}
	t.Cleanup(func() {
		if err := store.DeleteTable([]byte(name)); err != nil {
			t.Errorf("removing isolated SQL table: %v", err)
		}
	})
	key := []byte("corrupt")
	if err := store.Set([]byte(name), key, []byte("before")); err != nil {
		t.Fatal("seeding isolated SQL table failed")
	}
	driver, identifier := engine, fmt.Sprintf("\"%s\"", name)
	if engine == "postgresql" {
		driver = "pgx"
	} else {
		identifier = fmt.Sprintf("`%s`", name)
	}
	direct, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal("opening direct SQL connection failed")
	}
	defer direct.Close()
	query := fmt.Sprintf("UPDATE %s SET nvalue = NULL WHERE nkey = ?", identifier)
	if engine == "postgresql" {
		query = fmt.Sprintf("UPDATE %s SET nvalue = NULL WHERE nkey = $1", identifier)
	}
	if _, err := direct.Exec(query, key); err != nil {
		t.Fatal("injecting malformed SQL test value failed")
	}
	if _, err := store.List([]byte(name)); err == nil {
		t.Fatal("SQL List accepted a NULL value")
	}
}
