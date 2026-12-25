// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package sqltest

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"
)

type Target struct {
	DataSource string
	Database   string
}

func ActivateMTC(t *testing.T, ctx context.Context, backend string, authority *Target, targets []*Target) {
	t.Helper()
	if len(targets) != 4 || authority == nil {
		t.Fatal("MTC SQL service activation targets are incomplete")
	}
	if backend == "postgresql" &&
		os.Getenv("BIGFOOT_MTC_SQL_TEST_POSTGRES_SERVICE_PRINCIPAL") != "mtc_service" ||
		backend == "mysql" &&
			os.Getenv("BIGFOOT_MTC_SQL_TEST_MYSQL_SERVICE_PRINCIPAL") != "mtc_service@%" {
		t.Fatal("isolated SQL service principal differs from the test role")
	}
	for _, target := range targets {
		if target == nil || len(target.Database) == 0 ||
			len(target.Database) > 63 {
			t.Fatal("invalid isolated SQL test database name")
		}
		for _, char := range target.Database {
			if char < 'a' || char > 'z' {
				if char < '0' || char > '9' {
					if char != '_' {
						t.Fatal("invalid isolated SQL test database name")
					}
				}
			}
		}
	}
	open := func(config *Target) *sql.DB {
		t.Helper()
		engine := "pgx"
		if backend == "mysql" {
			engine = "mysql"
		}
		connection, err := sql.Open(engine, config.DataSource)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := connection.Close(); err != nil {
				t.Error("closing MTC fixture failed")
			}
		})
		return connection
	}
	admin := open(authority)
	switch backend {
	case "postgresql":
		if _, err := admin.ExecContext(ctx,
			"ALTER ROLE mtc_service LOGIN"); err != nil {
			t.Fatalf("enable isolated PostgreSQL service role: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(cleanupCtx,
				"ALTER ROLE mtc_service NOLOGIN"); err != nil {
				t.Errorf("disable isolated PostgreSQL service role: %v", err)
			}
		})
		for _, target := range targets {
			if _, err := admin.ExecContext(ctx,
				fmt.Sprintf("GRANT CONNECT ON DATABASE \"%s\" TO mtc_service",
					target.Database)); err != nil {
				t.Fatalf("grant PostgreSQL database access: %v", err)
			}
			connection := open(target)
			for _, statement := range []string{
				"GRANT USAGE ON SCHEMA public TO mtc_service",
				"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO mtc_service",
			} {
				if _, err := connection.ExecContext(ctx, statement); err != nil {
					t.Fatalf("grant PostgreSQL table access: %v", err)
				}
			}
		}
	case "mysql":
		if _, err := admin.ExecContext(ctx,
			"ALTER USER 'mtc_service'@'%' ACCOUNT UNLOCK"); err != nil {
			t.Fatalf("enable isolated MySQL service account: %v", err)
		}
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(cleanupCtx,
				"ALTER USER 'mtc_service'@'%' ACCOUNT LOCK"); err != nil {
				t.Errorf("disable isolated MySQL service account: %v", err)
			}
		})
		for _, target := range targets {
			statement := fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON `%s`.* TO 'mtc_service'@'%%'",
				target.Database)
			if _, err := admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("grant MySQL table access: %v", err)
			}
		}
	default:
		t.Fatal("unsupported SQL service activation backend")
	}
}

// EnableRA grants DML only on the isolated authority and disables login at teardown.
func EnableRA(t *testing.T, ctx context.Context, backend, initDSN string) {
	t.Helper()
	var grants []string
	var lock, unlock string
	switch backend {
	case "postgresql":
		grants = []string{
			"GRANT CONNECT ON DATABASE ra_test TO ra_service",
			"GRANT USAGE ON SCHEMA public TO ra_service",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ra_service",
		}
		unlock = "ALTER ROLE ra_service LOGIN"
		lock = "ALTER ROLE ra_service NOLOGIN"
	case "mysql":
		grants = []string{"GRANT SELECT, INSERT, UPDATE, DELETE ON ra_test.* TO 'ra_service'@'%'"}
		unlock = "ALTER USER 'ra_service'@'%' ACCOUNT UNLOCK"
		lock = "ALTER USER 'ra_service'@'%' ACCOUNT LOCK"
	default:
		t.Fatal("invalid RA test engine")
	}
	admin := openFixture(t, backend, initDSN)
	for _, grant := range grants {
		if _, err := admin.ExecContext(ctx, grant); err != nil {
			t.Fatal("grant disposable SQL data access")
		}
	}
	if _, err := admin.ExecContext(ctx, unlock); err != nil {
		t.Fatal("activate disposable SQL service")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, lock); err != nil {
			t.Error("disable disposable SQL service")
		}
	})
}

func SetRALogin(t *testing.T, ctx context.Context, backend, dsn string, enable bool) {
	t.Helper()
	admin := openFixture(t, backend, dsn)
	var lock, unlock string
	switch backend {
	case "postgresql":
		lock = "ALTER ROLE ra_service NOLOGIN"
		unlock = "ALTER ROLE ra_service LOGIN"
	case "mysql":
		lock = "ALTER USER 'ra_service'@'%' ACCOUNT LOCK"
		unlock = "ALTER USER 'ra_service'@'%' ACCOUNT UNLOCK"
	default:
		t.Fatal("unsupported RA test engine")
	}
	action := lock
	if enable {
		action = unlock
	}
	if _, err := admin.ExecContext(ctx, action); err != nil {
		t.Fatal("changing isolated login failed")
	}
}

func HoldRoleUntil(t *testing.T, backend, dsn string, roleKey []byte, release time.Time) {
	t.Helper()
	driver, query := "pgx", "SELECT nvalue FROM bigfoot_authority_role_v1 WHERE nkey = $1 FOR UPDATE"
	if backend == "mysql" {
		driver, query = "mysql", "SELECT nvalue FROM bigfoot_authority_role_v1 WHERE nkey = ? FOR UPDATE"
	}
	conn, e := sql.Open(driver, dsn)
	if e != nil {
		t.Fatal("cannot open SQL lock fixture")
	}
	tx, e := conn.BeginTx(t.Context(), nil)
	if e != nil {
		_ = conn.Close()
		t.Fatal("cannot begin SQL lock fixture")
	}
	var role []byte
	if e = tx.QueryRowContext(t.Context(), query, roleKey).Scan(&role); e != nil || string(role) != "active" || !time.Now().Before(release) {
		_ = tx.Rollback()
		_ = conn.Close()
		t.Fatal("cannot prove live SQL contention before lock release")
	}
	go func() {
		time.Sleep(time.Until(release))
		rollbackErr := tx.Rollback()
		closeErr := conn.Close()
		if rollbackErr != nil || closeErr != nil {
			os.Exit(92)
		}
	}()
}
