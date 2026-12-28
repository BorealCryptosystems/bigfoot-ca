// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/smallstep/nosql/database"
)

// ErrInvalidFixture rejects an invalid test fixture before any SQL operation.
var ErrInvalidFixture = errors.New("invalid storage test fixture")

// DeleteConflictMode controls which real deletions the fixture aborts.
type DeleteConflictMode uint8

const (
	// AbortFirstDelete aborts the first matching deletion only.
	AbortFirstDelete DeleteConflictMode = iota + 1
	// AbortEveryDelete aborts every matching deletion until the fixture is released.
	AbortEveryDelete
)

// DeleteConflict is a disposable PostgreSQL fixture, never a product capability.
// It operates on the public schema of an isolated test database. Methods must
// not be called concurrently. The caller must Close it even after a test error.
// It does not expose a connection, arbitrary SQL, or a business result.
type DeleteConflict interface {
	// Configure selects a nonempty key of at most 255 bytes and the abort mode.
	// The attempt counter is retained when the key changes.
	Configure(context.Context, []byte, DeleteConflictMode) error
	// Attempts counts matching deletions, including rolled-back attempts.
	Attempts(context.Context) (int64, error)
	// Release removes the trigger; it neither deletes rows nor retries an effect.
	Release(context.Context) error
	// Close removes only the fixture's own DDL resources and closes its connection.
	Close() error
}

// SQLIsolation reads the actual session isolation of a configured nosql fixture.
// Only PostgreSQL and MySQL are supported. The connection is always closed.
// Empty connection strings are refused. DSNs may contain credentials;
// callers must not log them.
func SQLIsolation(ctx context.Context, driver, dsn string) (level string, err error) {
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return "", err
	}
	defer cancel()
	var engine, query string
	switch driver {
	case "postgresql":
		engine, query = "pgx", "SHOW transaction_isolation"
	case "mysql":
		engine, query = "mysql", "SELECT @@transaction_isolation"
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
	connection, err := sql.Open(engine, dsn)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, connection.Close()) }()
	err = connection.QueryRowContext(bounded, query).Scan(&level)
	return level, err
}

func fixtureContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, ErrInvalidFixture
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	// Match the integration campaign's supervision bound; this is not a latency target.
	bounded, cancel := context.WithTimeout(ctx, 300*time.Second)
	return bounded, cancel, nil
}

func validDeleteTarget(table string, key []byte, mode DeleteConflictMode) bool {
	if len(table) == 0 || len(table) > 63 || len(key) == 0 || len(key) > 255 {
		return false
	}
	for i, c := range []byte(table) {
		if c >= 'a' && c <= 'z' || c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return mode == AbortFirstDelete || mode == AbortEveryDelete
}
