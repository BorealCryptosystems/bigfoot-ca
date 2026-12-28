// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/testutil"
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
	var initializer, service, initDSN, runtimeDSN string
	switch backend {
	case "postgresql":
		initializer, service = "postgres", "ra_service"
		const format = "postgres://%s:%s@pg:5432/ra_test?sslmode=verify-full&sslrootcert=/run/ra/pg-cert.pem"
		initDSN = fmt.Sprintf(format, initializer, password("pg-root"))
		runtimeDSN = fmt.Sprintf(format, service, password("pg-app"))
	case "mysql":
		initializer, service = "root@%", "ra_service@%"
		const format = "%s:%s@tcp(mysql:3306)/ra_test?tls=true&parseTime=true"
		initDSN = fmt.Sprintf(format, "root", password("mysql-root"))
		runtimeDSN = fmt.Sprintf(format, "ra_service", password("mysql-app"))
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
	if err := testutil.GrantFixtureServiceData(ctx, backend, initDSN, "ra_test", service); err != nil {
		t.Fatalf("grant disposable SQL data access (%T)", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := testutil.SetFixtureServiceLogin(cleanup, backend, initDSN, service, false); err != nil {
			t.Errorf("disable disposable SQL service (%T)", err)
		}
	})
	if err := testutil.SetFixtureServiceLogin(ctx, backend, initDSN, service, true); err != nil {
		t.Fatalf("activate disposable SQL service (%T)", err)
	}
	cfg.DB = runtimeConfig
}
