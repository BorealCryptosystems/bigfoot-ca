// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/smallstep/nosql/database"
)

// SetFixtureServiceLogin enables or disables an existing account on an isolated
// SQL fixture. It never creates an account or changes a password. PostgreSQL
// principals are lowercase identifiers; MySQL principals use name@%.
// Only explicitly configured PostgreSQL/MySQL connections are accepted.
func SetFixtureServiceLogin(ctx context.Context, driver, dsn, principal string, enabled bool) error {
	name, err := fixtureServiceName(driver, principal)
	if err != nil {
		return err
	}
	return withFixtureServiceSQL(ctx, driver, dsn, func(bounded context.Context, connection *sql.DB) error {
		var statement string
		if driver == "postgresql" {
			state := "NOLOGIN"
			if enabled {
				state = "LOGIN"
			}
			statement = fmt.Sprintf(`ALTER ROLE "%s" %s`, name, state)
		} else {
			state := "LOCK"
			if enabled {
				state = "UNLOCK"
			}
			statement = fmt.Sprintf("ALTER USER '%s'@'%%' ACCOUNT %s", name, state)
		}
		_, err := connection.ExecContext(bounded, statement)
		return err
	})
}

// GrantFixtureServiceData grants only SELECT/INSERT/UPDATE/DELETE on existing
// fixture tables, plus PostgreSQL database/schema access. It does not grant
// schema creation, role administration or ownership. The requested database
// must equal the database selected by the connection before any grant.
// Names use lowercase ASCII identifiers of at most 63 bytes.
// Grants are not an atomic group; keep the service account disabled until
// all required grants succeed. The caller owns the fixture account lifecycle.
func GrantFixtureServiceData(ctx context.Context, driver, dsn, dbName, principal string) error {
	name, err := fixtureServiceName(driver, principal)
	if err != nil {
		return err
	}
	if !fixtureServiceIdentifier(dbName) {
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
		if actual != dbName {
			return ErrInvalidFixture
		}
		var statements []string
		if driver == "postgresql" {
			statements = []string{
				fmt.Sprintf(`GRANT CONNECT ON DATABASE "%s" TO "%s"`, dbName, name),
				fmt.Sprintf(`GRANT USAGE ON SCHEMA public TO "%s"`, name),
				fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "%s"`, name),
			}
		} else {
			statements = []string{
				fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON `%s`.* TO '%s'@'%%'", dbName, name),
			}
		}
		for _, statement := range statements {
			if _, err := connection.ExecContext(bounded, statement); err != nil {
				return err
			}
		}
		return nil
	})
}

func withFixtureServiceSQL(ctx context.Context, driver, dsn string, operation func(context.Context, *sql.DB) error) (err error) {
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	engine, err := fixtureSQLEngine(driver, dsn)
	if err != nil {
		return err
	}
	connection, err := sql.Open(engine, dsn)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, connection.Close()) }()
	return operation(bounded, connection)
}

func fixtureSQLEngine(driver, dsn string) (string, error) {
	var engine string
	switch driver {
	case "postgresql":
		engine = "pgx"
	case "mysql":
		engine = "mysql"
	default:
		return "", database.ErrOpNotSupported
	}
	if strings.TrimSpace(dsn) == "" {
		return "", ErrInvalidFixture
	}
	available := false
	for _, registered := range sql.Drivers() {
		if registered == engine {
			available = true
		}
	}
	if !available {
		return "", database.ErrOpNotSupported
	}
	return engine, nil
}

func fixtureServiceName(driver, principal string) (string, error) {
	name := principal
	switch driver {
	case "postgresql":
	case "mysql":
		if !strings.HasSuffix(principal, "@%") {
			return "", ErrInvalidFixture
		}
		name = strings.TrimSuffix(principal, "@%")
	default:
		return "", database.ErrOpNotSupported
	}
	if !fixtureServiceIdentifier(name) {
		return "", ErrInvalidFixture
	}
	return name, nil
}

func fixtureServiceIdentifier(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for i, c := range []byte(name) {
		if c >= 'a' && c <= 'z' || c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}
