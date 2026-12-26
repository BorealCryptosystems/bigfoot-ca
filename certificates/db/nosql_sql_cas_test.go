// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var sqlCASTLSRegistration struct {
	once sync.Once
	err  error
}

func sqlCASBackends(t testing.TB) []struct {
	name string
	dsn  string
} {
	t.Helper()
	if caFile := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE"); caFile != "" {
		sqlCASTLSRegistration.once.Do(func() {
			caPEM, err := os.ReadFile(caFile)
			if err != nil {
				sqlCASTLSRegistration.err = err
				return
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(caPEM) {
				sqlCASTLSRegistration.err = errors.New("test MySQL CA file has no certificate")
				return
			}
			sqlCASTLSRegistration.err = mysqldriver.RegisterTLSConfig("bigfoot-v01-verified", &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
			})
		})
		if sqlCASTLSRegistration.err != nil {
			t.Fatal(sqlCASTLSRegistration.err)
		}
	}
	var backends []struct {
		name string
		dsn  string
	}
	for _, backend := range []struct {
		name string
		env  string
	}{
		{name: "postgresql", env: "BIGFOOT_SQL_TEST_POSTGRES_DSN"},
		{name: "mysql", env: "BIGFOOT_SQL_TEST_MYSQL_DSN"},
	} {
		if dsn := os.Getenv(backend.env); dsn != "" {
			backends = append(backends, struct {
				name string
				dsn  string
			}{name: backend.name, dsn: dsn})
		}
	}
	if len(backends) == 0 {
		t.Skip("no isolated SQL integration database configured")
	}
	return backends
}

func newSQLCASTable(t *testing.T, first, second database.DB) []byte {
	t.Helper()
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	table := []byte("bigfoot_cas_" + hex.EncodeToString(suffix[:]))
	var group sync.WaitGroup
	errors := make(chan error, 2)
	for _, store := range []database.DB{first, second} {
		group.Add(1)
		go func(store database.DB) {
			defer group.Done()
			errors <- store.CreateTable(table)
		}(store)
	}
	group.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatalf("concurrent table creation failed: %v", err)
		}
	}
	t.Cleanup(func() {
		if err := first.DeleteTable(table); err != nil {
			t.Errorf("removing isolated SQL test table: %v", err)
		}
	})
	return table
}

func TestBigfootSQLCASAbsentConcurrent(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			if expected := os.Getenv("BIGFOOT_SQL_TEST_EXPECT_ISOLATION"); expected != "" {
				driver, query := backend.name, "SELECT @@transaction_isolation"
				if backend.name == "postgresql" {
					driver, query = "pgx", "SHOW transaction_isolation"
				}
				direct, err := sql.Open(driver, backend.dsn)
				if err != nil {
					t.Fatal("opening SQL isolation probe failed")
				}
				defer direct.Close()
				var actual string
				if err := direct.QueryRow(query).Scan(&actual); err != nil {
					t.Fatal("reading SQL isolation level failed")
				}
				normalize := func(value string) string {
					return strings.ToLower(strings.ReplaceAll(value, "-", " "))
				}
				if normalize(actual) != normalize(expected) {
					t.Fatalf("SQL isolation=%q, want %q", actual, expected)
				}
				t.Logf("SQL isolation=%s", actual)
			}
			first, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("first isolated SQL connection failed")
			}
			t.Cleanup(func() {
				if err := first.Close(); err != nil {
					t.Error(err)
				}
			})
			second, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("second isolated SQL connection failed")
			}
			t.Cleanup(func() {
				if err := second.Close(); err != nil {
					t.Error(err)
				}
			})
			table := newSQLCASTable(t, first, second)
			const contenders = 16
			const rounds = 12
			for _, inTransaction := range []bool{false, true} {
				for round := range rounds {
					key := []byte{byte(inTransactionAsInt(inTransaction)), byte(round)}
					start := make(chan struct{})
					type result struct {
						value   byte
						swapped bool
						err     error
					}
					results := make(chan result, contenders)
					var group sync.WaitGroup
					for worker := range contenders {
						store := first
						if worker%2 == 1 {
							store = second
						}
						group.Add(1)
						go func(value byte) {
							defer group.Done()
							<-start
							if inTransaction {
								tx := new(database.Tx)
								tx.Cas(table, key, []byte{value})
								err := store.Update(tx)
								results <- result{value, tx.Operations[0].Swapped, err}
								return
							}
							_, swapped, err := store.CmpAndSwap(table, key, nil, []byte{value})
							results <- result{value, swapped, err}
						}(byte(worker))
					}
					close(start)
					group.Wait()
					close(results)
					successes := 0
					var winningValue byte
					for got := range results {
						if got.err != nil {
							t.Errorf("SQL CAS returned an unexpected error: %v", got.err)
						}
						if got.swapped {
							successes++
							winningValue = got.value
						}
					}
					if successes != 1 {
						t.Fatalf("round %d transaction=%v successes=%d, want one", round, inTransaction, successes)
					}
					stored, err := second.Get(table, key)
					if err != nil || !bytes.Equal(stored, []byte{winningValue}) {
						t.Fatalf("round %d stored value does not match winner: %v", round, err)
					}
				}
			}
			key := []byte("empty")
			if err := first.Set(table, key, []byte{}); err != nil {
				t.Fatal(err)
			}
			bounded, ok := second.(interface {
				GetBounded([]byte, []byte, int) ([]byte, error)
			})
			if !ok {
				t.Fatal("SQL store has no bounded point read")
			}
			if value, err := bounded.GetBounded(table, key, 1); err != nil || len(value) != 0 {
				t.Fatalf("present empty SQL value was not readable: length=%d err=%v", len(value), err)
			}
			if _, err := bounded.GetBounded(table, []byte("missing-empty"), 1); !nosql.IsErrNotFound(err) {
				t.Fatalf("missing SQL key did not return not found: %v", err)
			}
			if _, swapped, err := second.CmpAndSwap(table, key, nil, []byte("incorrect")); err != nil || swapped {
				t.Fatalf("absent CAS accepted present empty value: swapped=%v err=%v", swapped, err)
			}
			missing := []byte("missing-empty")
			if _, swapped, err := second.CmpAndSwap(table, missing, []byte{}, []byte("incorrect")); err != nil || swapped {
				t.Fatalf("empty CAS accepted missing key: swapped=%v err=%v", swapped, err)
			}
			for _, check := range []struct {
				key   []byte
				value []byte
			}{
				{key: key, value: nil},
				{key: missing, value: []byte{}},
			} {
				tx := new(database.Tx)
				tx.Cmp(table, check.key, check.value)
				if err := second.Update(tx); !errors.Is(err, database.ErrCompareFailed) {
					t.Fatalf("SQL comparison accepted mismatched presence: %v", err)
				}
			}
			for _, check := range []struct {
				key      []byte
				expected []byte
				wantSwap bool
			}{
				{key: key, expected: nil},
				{key: missing, expected: []byte{}},
				{key: key, expected: []byte{}, wantSwap: true},
			} {
				entry := &database.TxEntry{
					Bucket: table, Key: check.key, Cmd: database.CmpAndSwap,
					CmpValue: check.expected, Value: []byte("transaction-updated"),
				}
				if err := second.Update(&database.Tx{Operations: []*database.TxEntry{entry}}); err != nil || entry.Swapped != check.wantSwap {
					t.Fatalf("SQL transaction CAS on %q: swapped=%v err=%v", check.key, entry.Swapped, err)
				}
			}
			if _, swapped, err := second.CmpAndSwap(table, key, []byte("transaction-updated"), []byte("updated")); err != nil || !swapped {
				t.Fatalf("matching CAS rejected present value: swapped=%v err=%v", swapped, err)
			}
			if _, swapped, err := second.CmpAndSwap(table, key, []byte("incorrect"), []byte("lost")); err != nil || swapped {
				t.Fatalf("incorrect old value changed SQL key: swapped=%v err=%v", swapped, err)
			}
			if _, swapped, err := first.CmpAndSwap(table, key, []byte("updated"), []byte("current")); err != nil || !swapped {
				t.Fatalf("matching old value did not change SQL key: swapped=%v err=%v", swapped, err)
			}
			if stored, err := second.Get(table, key); err != nil || !bytes.Equal(stored, []byte("current")) {
				t.Fatalf("SQL key changed after incorrect comparison: %v", err)
			}
			if backend.name == "postgresql" {
				aborted := new(database.Tx)
				aborted.Get(table, key)
				aborted.Cmp(table, key, []byte("incorrect"))
				if err := first.Update(aborted); err == nil || aborted.Operations[0].Result != nil {
					t.Fatalf("aborted transaction exposed a read result: %v", err)
				}
			}
			entries, err := second.List(table)
			if err != nil || len(entries) != 2*rounds+1 {
				t.Fatalf("SQL List lost entries: count=%d err=%v", len(entries), err)
			}
			rollback := new(database.Tx)
			rollback.Set(table, []byte("rollback"), []byte("uncommitted"))
			rollback.Cas(table, make([]byte, 256), []byte("invalid"))
			if err := first.Update(rollback); err == nil {
				t.Fatal("SQL transaction accepted an oversized CAS key")
			}
			if _, err := second.Get(table, []byte("rollback")); !nosql.IsErrNotFound(err) {
				t.Fatalf("failed SQL transaction committed an earlier write: %v", err)
			}
			if err := first.Del(table, key); err != nil {
				t.Fatalf("SQL Del failed: %v", err)
			}
			if _, err := second.Get(table, key); !nosql.IsErrNotFound(err) {
				t.Fatalf("deleted SQL key remained visible: %v", err)
			}
			if _, swapped, err := second.CmpAndSwap(table, make([]byte, 256), nil, []byte("x")); err == nil || swapped {
				t.Fatalf("oversized SQL key accepted: swapped=%v err=%v", swapped, err)
			}
		})
	}
}

func TestBigfootSQLRejectsIncompatibleTable(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening isolated SQL store failed")
			}
			defer store.Close()
			driver := backend.name
			if driver == "postgresql" {
				driver = "pgx"
			}
			direct, err := sql.Open(driver, backend.dsn)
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
			if backend.name == "mysql" {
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
			if backend.name == "postgresql" {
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
			if backend.name == "mysql" {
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
		})
	}
}

func TestBigfootSQLAcceptsWidenedMySQLTable(t *testing.T) {
	var dsn string
	for _, backend := range sqlCASBackends(t) {
		if backend.name == "mysql" {
			dsn = backend.dsn
		}
	}
	if dsn == "" {
		t.Skip("isolated MySQL database not configured")
	}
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

func TestBigfootSQLListRejectsNullValue(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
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
			driver, identifier := backend.name, fmt.Sprintf("\"%s\"", name)
			if backend.name == "postgresql" {
				driver = "pgx"
			} else {
				identifier = fmt.Sprintf("`%s`", name)
			}
			direct, err := sql.Open(driver, backend.dsn)
			if err != nil {
				t.Fatal("opening direct SQL connection failed")
			}
			defer direct.Close()
			query := fmt.Sprintf("UPDATE %s SET nvalue = NULL WHERE nkey = ?", identifier)
			if backend.name == "postgresql" {
				query = fmt.Sprintf("UPDATE %s SET nvalue = NULL WHERE nkey = $1", identifier)
			}
			if _, err := direct.Exec(query, key); err != nil {
				t.Fatal("injecting malformed SQL test value failed")
			}
			if _, err := store.List([]byte(name)); err == nil {
				t.Fatal("SQL List accepted a NULL value")
			}
		})
	}
}

func inTransactionAsInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestBigfootSQLCASAfterReopen(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			first, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening first SQL connection failed")
			}
			t.Cleanup(func() {
				if err := first.Close(); err != nil {
					t.Error(err)
				}
			})
			second, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening second SQL connection failed")
			}
			secondOpen := true
			t.Cleanup(func() {
				if secondOpen {
					if err := second.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			table := newSQLCASTable(t, first, second)
			key := []byte("reopen")
			if _, swapped, err := first.CmpAndSwap(table, key, nil, []byte("first")); err != nil || !swapped {
				t.Fatalf("initial SQL reservation failed: swapped=%v err=%v", swapped, err)
			}
			if err := second.Close(); err != nil {
				t.Fatal(err)
			}
			secondOpen = false
			reopened, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("reopening SQL connection failed")
			}
			t.Cleanup(func() {
				if err := reopened.Close(); err != nil {
					t.Error(err)
				}
			})
			if stored, err := reopened.Get(table, key); err != nil || !bytes.Equal(stored, []byte("first")) {
				t.Fatalf("reopened SQL connection lost committed value: %v", err)
			}
			if _, swapped, err := reopened.CmpAndSwap(table, key, []byte("first"), []byte("second")); err != nil || !swapped {
				t.Fatalf("CAS after reopen failed: swapped=%v err=%v", swapped, err)
			}
			if stored, err := first.Get(table, key); err != nil || !bytes.Equal(stored, []byte("second")) {
				t.Fatalf("other SQL connection did not observe committed CAS: %v", err)
			}
		})
	}
}

func TestBigfootMySQLRejectsClientFoundRows(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("no isolated MySQL integration database configured")
	}
	configuration, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatal("isolated MySQL DSN is invalid")
	}
	configuration.ClientFoundRows = true
	opened, err := nosql.New("mysql", configuration.FormatDSN())
	if err == nil {
		if closeErr := opened.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("MySQL clientFoundRows=true was accepted")
	}
	if !strings.Contains(err.Error(), "clientFoundRows=true") {
		t.Fatal("MySQL rejected DSN for an unexpected reason")
	}
}

func TestBigfootSQLTransactionReadAfterWriteAndRollback(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening isolated SQL connection failed")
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
			table := []byte("bigfoot_tx_" + hex.EncodeToString(suffix[:]))
			if err := store.CreateTable(table); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.DeleteTable(table); err != nil {
					t.Error(err)
				}
			})
			committed := new(database.Tx)
			committed.Set(table, []byte("committed"), []byte("value"))
			committed.Cmp(table, []byte("committed"), []byte("value"))
			if err := store.Update(committed); err != nil {
				t.Fatalf("SQL read-after-write transaction failed: %v", err)
			}
			if value, err := store.Get(table, []byte("committed")); err != nil || !bytes.Equal(value, []byte("value")) {
				t.Fatalf("SQL read-after-write result was not durable: %q, %v", value, err)
			}
			missingKey := []byte("bigfoot_missing_" + hex.EncodeToString(suffix[:]))
			missing := new(database.Tx)
			missing.Set(table, []byte("missing"), []byte("uncommitted"))
			missing.Get(table, missingKey)
			if err := store.Update(missing); !nosql.IsErrNotFound(err) {
				t.Fatalf("missing SQL key returned %v", err)
			}
			if _, err := store.Get(table, []byte("missing")); !nosql.IsErrNotFound(err) {
				t.Fatalf("missing-key SQL transaction retained a write: %v", err)
			}
		})
	}
}

// TestBigfootSQLServerRestart runs in two processes with a real database-server
// restart between phases. The marker is deliberately retained after seed.
func TestBigfootSQLServerRestart(t *testing.T) {
	phase := os.Getenv("BIGFOOT_SQL_TEST_RESTART_PHASE")
	if phase == "" {
		t.Skip("server-restart phase not configured")
	}
	if phase != "seed" && phase != "verify" {
		t.Fatal("invalid server-restart phase")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening SQL connection failed")
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			}()
			table := []byte("bigfoot_v01_restart")
			key := []byte("durable-marker")
			if phase == "seed" {
				if err := store.CreateTable(table); err != nil {
					t.Fatal(err)
				}
				if err := store.Set(table, key, []byte("before-restart")); err != nil {
					t.Fatal(err)
				}
				return
			}
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, []byte("before-restart")) {
				t.Fatalf("server restart did not preserve marker: %v", err)
			}
			if _, swapped, err := store.CmpAndSwap(table, key, []byte("before-restart"), []byte("after-restart")); err != nil || !swapped {
				t.Fatalf("CAS after server restart failed: swapped=%v err=%v", swapped, err)
			}
			if err := store.DeleteTable(table); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBigfootSQLRejectsUntrustedTLS(t *testing.T) {
	if dsn := os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_BAD_TLS_DSN"); dsn != "" {
		t.Run("postgresql", func(t *testing.T) {
			store, err := nosql.New("postgresql", dsn)
			if err == nil {
				store.Close()
				t.Fatal("PostgreSQL accepted an untrusted TLS server")
			}
			if !strings.Contains(err.Error(), "x509:") {
				t.Fatal("PostgreSQL refused the connection for a reason other than certificate verification")
			}
		})
	}
	if dsn := os.Getenv("BIGFOOT_SQL_TEST_MYSQL_BAD_TLS_DSN"); dsn != "" {
		t.Run("mysql", func(t *testing.T) {
			caPEM, err := os.ReadFile(os.Getenv("BIGFOOT_SQL_TEST_MYSQL_BAD_TLS_CA_FILE"))
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(caPEM) {
				t.Fatal("test CA file has no certificate")
			}
			if err := mysqldriver.RegisterTLSConfig("bigfoot-v01-untrusted", &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
			}); err != nil {
				t.Fatal(err)
			}
			store, err := nosql.New("mysql", dsn)
			if err == nil {
				store.Close()
				t.Fatal("MySQL accepted an untrusted TLS server")
			}
			if !strings.Contains(err.Error(), "x509:") {
				t.Fatal("MySQL refused the connection for a reason other than certificate verification")
			}
		})
	}
	if os.Getenv("BIGFOOT_SQL_TEST_POSTGRES_BAD_TLS_DSN") == "" &&
		os.Getenv("BIGFOOT_SQL_TEST_MYSQL_BAD_TLS_DSN") == "" {
		t.Skip("untrusted TLS integration DSNs not configured")
	}
}

func TestBigfootSQLPoolLimit(t *testing.T) {
	if _, err := New(&Config{Type: "postgresql", MaxOpenConns: -1}); err == nil {
		t.Fatal("negative SQL pool limit was accepted")
	}
	if _, err := New(&Config{Type: "bbolt", MaxOpenConns: 1}); err == nil {
		t.Fatal("SQL pool limit was accepted for a local backend")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := OpenForRole(&Config{
				Type:         backend.name,
				DataSource:   backend.dsn,
				MaxOpenConns: 2,
			})
			if err != nil {
				t.Fatal("opening SQL store with a pool limit failed")
			}
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			pool, ok := store.DB.(interface{ MaxOpenConns() int })
			if !ok || pool.MaxOpenConns() != 2 {
				t.Fatal("SQL pool did not apply the configured connection limit")
			}
		})
	}
}

func TestBigfootSQLLegacySchemaRow(t *testing.T) {
	if os.Getenv("BIGFOOT_SQL_TEST_LEGACY_SCHEMA") != "1" {
		t.Skip("legacy SQL schema fixture not prepared")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening legacy SQL schema failed")
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			}()
			table := []byte("bigfoot_v01_legacy")
			key := []byte("legacy")
			value := []byte("smallstep-nosql-v0.8.0")
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, value) {
				t.Fatalf("legacy SQL value is unreadable: %v", err)
			}
			if _, swapped, err := store.CmpAndSwap(table, key, value, []byte("bigfoot-v01")); err != nil || !swapped {
				t.Fatalf("legacy SQL value could not be updated: swapped=%v err=%v", swapped, err)
			}
			if got, err := store.Get(table, key); err != nil || !bytes.Equal(got, []byte("bigfoot-v01")) {
				t.Fatalf("updated legacy SQL value is unreadable: %v", err)
			}
			if err := store.DeleteTable(table); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBigfootSQLQuotedIdentifiers(t *testing.T) {
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening isolated SQL store failed")
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			}()
			table := []byte("bigfoot_v01_` ; DROP TABLE no; --")
			if err := store.CreateTable(table); err != nil {
				t.Fatal("quoted SQL table name was not accepted")
			}
			defer func() {
				if err := store.DeleteTable(table); err != nil {
					t.Error(err)
				}
			}()
			if err := store.Set(table, []byte("key"), []byte("value")); err != nil {
				t.Fatal("write through quoted SQL table failed")
			}
			if got, err := store.Get(table, []byte("key")); err != nil || !bytes.Equal(got, []byte("value")) {
				t.Fatalf("read through quoted SQL table failed: %v", err)
			}
		})
	}
}

func TestBigfootSQLRestoredState(t *testing.T) {
	if os.Getenv("BIGFOOT_SQL_TEST_RESTORED") != "1" {
		t.Skip("restored SQL database not configured")
	}
	for _, backend := range sqlCASBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, backend.dsn)
			if err != nil {
				t.Fatal("opening restored SQL database failed")
			}
			defer func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			}()
			table := []byte("bigfoot_v01_restore_marker")
			key := []byte("marker")
			before := []byte("before-backup")
			got, err := store.Get(table, key)
			if err != nil || !bytes.Equal(got, before) {
				t.Fatalf("restored SQL marker is missing: %v", err)
			}
			if _, swapped, err := store.CmpAndSwap(table, key, before, []byte("after-restore")); err != nil || !swapped {
				t.Fatalf("CAS on restored SQL database failed: swapped=%v err=%v", swapped, err)
			}
		})
	}
}
