//go:build nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"os"
	"testing"
)

func configureMySQLTLS(t testing.TB) {
	t.Helper()
	if os.Getenv("BIGFOOT_SQL_TEST_MYSQL_TLS_CA_FILE") != "" {
		t.Fatal("MySQL TLS fixture requested with the MySQL driver disabled")
	}
}
