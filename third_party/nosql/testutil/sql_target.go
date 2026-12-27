// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"database/sql"
)

// CheckFixtureDatabase verifies the database actually selected by an explicit
// PostgreSQL/MySQL fixture connection. It only reads the current database name;
// it does not create a database or inspect application data. The connection is
// always closed and the context is bounded to the fixture's 300-second limit.
// expected must be nonempty and is compared exactly, never inserted into SQL.
// A mismatch is ErrInvalidFixture; native connection/read errors are preserved.
// DSNs may contain credentials and must not be logged.
func CheckFixtureDatabase(ctx context.Context, driver, dsn, expected string) error {
	if expected == "" {
		return ErrInvalidFixture
	}
	return withFixtureServiceSQL(ctx, driver, dsn, func(bounded context.Context, connection *sql.DB) error {
		query := "SELECT current_database()"
		if driver == "mysql" {
			query = "SELECT DATABASE()"
		}
		var actual string
		if err := connection.QueryRowContext(bounded, query).Scan(&actual); err != nil {
			return err
		}
		if actual != expected {
			return ErrInvalidFixture
		}
		return nil
	})
}
