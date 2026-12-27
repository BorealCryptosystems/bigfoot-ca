// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package testutil configures real storage fixtures for integration tests.
// It does not expose native connections or execute application SQL.
package testutil

import (
	"os"
	"testing"
)

// SQLBackend identifies an explicitly configured integration fixture.
type SQLBackend struct {
	// Name selects the nosql driver.
	Name string
	// DSN is the existing connection string. It may contain credentials and
	// must not be logged or included in failure messages.
	DSN string
}

// ConfigureSQLTLS configures the optional MySQL fixture trust profile from
// BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE. The first configured profile is retained
// for the test process. Missing or malformed trust roots fail the test; no
// unverified connection is allowed. This helper opens no database connection.
func ConfigureSQLTLS(t testing.TB) {
	t.Helper()
	configureMySQLTLS(t)
}

// SQLBackends reads BIGFOOT_SQL_TEST_POSTGRES_DSN and BIGFOOT_SQL_TEST_MYSQL_DSN.
// An optional BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE configures the existing named
// TLS profile for MySQL with certificate and hostname verification. A malformed
// trust file fails the test; it never permits an unverified connection.
// With no configured fixture, the test is skipped rather than simulated.
// The caller owns and closes any nosql handles it subsequently opens.
func SQLBackends(t testing.TB) []SQLBackend {
	t.Helper()
	ConfigureSQLTLS(t)
	var backends []SQLBackend
	for _, configuration := range []struct {
		name        string
		environment string
	}{
		{
			name:        "postgresql",
			environment: "BIGFOOT_SQL_TEST_POSTGRES_DSN",
		},
		{
			name:        "mysql",
			environment: "BIGFOOT_SQL_TEST_MYSQL_DSN",
		},
	} {
		if dsn := os.Getenv(configuration.environment); dsn != "" {
			backends = append(backends, SQLBackend{
				Name: configuration.name,
				DSN:  dsn,
			})
		}
	}
	if len(backends) == 0 {
		t.Skip("no isolated SQL integration database configured")
	}
	return backends
}
