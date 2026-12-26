// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// prepareRAStore is restricted to disposable SQL servers on the isolated
// integration network. The initializer and service have distinct credentials.
// The application never receives the initializer configuration.
func prepareRAStore(t *testing.T, cfg *config.Config, backend string) {
	t.Helper()
	if os.Getenv("BIGFOOT_RA_TEST_DISPOSABLE_SQL") != "1" {
		t.Skip("disposable RA SQL fixtures are not configured")
	}
	password := func(name string) string {
		t.Helper()
		data, err := os.ReadFile("/run/ra/" + name + "-pass")
		if err != nil {
			t.Fatal("missing disposable SQL credential")
		}
		s := strings.TrimSpace(string(data))
		if _, err := hex.DecodeString(s); err != nil || len(s) != 48 {
			t.Fatal("invalid disposable SQL credential")
		}
		return s
	}
	var driver, initializer, service, initDSN, runtimeDSN, unlock, lock string
	var grants []string
	switch backend {
	case "postgresql":
		driver, initializer, service = "pgx", "postgres", "ra_service"
		const format = "postgres://%s:%s@pg:5432/ra_test?sslmode=verify-full&sslrootcert=/run/ra/pg-cert.pem"
		initDSN = fmt.Sprintf(format, initializer, password("pg-root"))
		runtimeDSN = fmt.Sprintf(format, service, password("pg-app"))
		grants = []string{
			"GRANT CONNECT ON DATABASE ra_test TO ra_service",
			"GRANT USAGE ON SCHEMA public TO ra_service",
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ra_service",
		}
		unlock = "ALTER ROLE ra_service LOGIN"
		lock = "ALTER ROLE ra_service NOLOGIN"
	case "mysql":
		driver, initializer, service = "mysql", "root@%", "ra_service@%"
		const format = "%s:%s@tcp(mysql:3306)/ra_test?tls=true&parseTime=true"
		initDSN = fmt.Sprintf(format, "root", password("mysql-root"))
		runtimeDSN = fmt.Sprintf(format, "ra_service", password("mysql-app"))
		grants = []string{"GRANT SELECT, INSERT, UPDATE, DELETE ON ra_test.* TO 'ra_service'@'%'"}
		unlock = "ALTER USER 'ra_service'@'%' ACCOUNT UNLOCK"
		lock = "ALTER USER 'ra_service'@'%' ACCOUNT LOCK"
	default:
		t.Fatal("unsupported disposable SQL backend")
	}
	makeConfig := func(dsn string) *db.Config {
		return &db.Config{Type: backend, DataSource: dsn, Database: "ra_test", SQLOperationTimeout: "15s"}
	}
	initConfig := makeConfig(initDSN)
	runtimeConfig := makeConfig(runtimeDSN)
	classic := &config.Config{
		DB:              runtimeConfig,
		AuthorityConfig: cfg.AuthorityConfig,
		ACMEOrderLimits: cfg.ACMEOrderLimits,
	}
	// Match the existing SQL integration test's schema initialization budget.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	target, err := SQLAuthorityTargetDigest(ctx, initConfig)
	if err != nil {
		t.Fatalf("inspect disposable SQL target (%T)", err)
	}
	if err := InitializeEmptySQLAuthority(ctx, classic, initConfig, initializer, service, target); err != nil {
		t.Fatalf("initialize disposable SQL authority (%T)", err)
	}
	admin, err := sql.Open(driver, initDSN)
	if err != nil {
		t.Fatal("open disposable SQL initializer")
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Error("close disposable SQL initializer")
		}
	})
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
	cfg.DB = runtimeConfig
}
