// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package sqltest owns disposable SQL fixtures. Only test binaries may
// import it. Helpers never return a raw driver, query executor or transaction.
package sqltest

import (
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
)

func RegisterMySQLTLS(name string, cfg *tls.Config) error {
	return mysql.RegisterTLSConfig(name, cfg)
}

func WithFoundRows(t *testing.T, dsn string) string {
	t.Helper()
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal("invalid isolated MySQL DSN")
	}
	cfg.ClientFoundRows = true
	return cfg.FormatDSN()
}

func DatabaseName(t *testing.T, engine, dsn string) string {
	t.Helper()
	switch engine {
	case "mysql":
		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			t.Fatal("invalid isolated MySQL DSN")
		}
		return cfg.DBName
	case "postgresql":
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal("invalid isolated PostgreSQL DSN")
		}
		return cfg.Database
	default:
		t.Fatal("invalid test engine")
		return ""
	}
}

func openFixture(t *testing.T, engine, dsn string) *sql.DB {
	t.Helper()
	switch engine {
	case "postgresql":
		engine = "pgx"
	case "mysql":
	default:
		t.Fatal("unsupported test engine")
	}
	db, err := sql.Open(engine, dsn)
	if err != nil {
		t.Fatal("cannot open isolated database")
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("cannot close isolated database")
		}
	})
	return db
}

func Isolation(t *testing.T, engine, dsn string) string {
	t.Helper()
	db := openFixture(t, engine, dsn)
	query := "SHOW transaction_isolation"
	if engine == "mysql" {
		query = "SELECT @@transaction_isolation"
	}
	var level string
	if err := db.QueryRowContext(t.Context(), query).Scan(&level); err != nil {
		t.Fatal("reading SQL isolation level failed")
	}
	return level
}

var fixtureTable = regexp.MustCompile("^[a-z][a-z0-9_]{0,62}$")

// LockRow returns only the release action. The uncommitted write and
// transaction stay inside the test adapter.
func LockRow(t *testing.T, engine, dsn string, table, key []byte) func() error {
	t.Helper()
	if !fixtureTable.Match(table) {
		t.Fatal("invalid test table")
	}
	db := openFixture(t, engine, dsn)
	statement := fmt.Sprintf("UPDATE %q SET nvalue = $1 WHERE nkey = $2", table)
	if engine == "mysql" {
		statement = fmt.Sprintf("UPDATE `%s` SET nvalue = ? WHERE nkey = ?", table)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal("cannot start isolated lock")
	}
	t.Cleanup(func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("releasing isolated row failed")
		}
	})
	result, err := tx.ExecContext(t.Context(), statement, []byte("held"), key)
	if err != nil {
		t.Fatal("locking test row failed")
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("test row was not locked")
	}
	return tx.Rollback
}
