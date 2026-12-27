// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
)

// FixtureRecordLock holds one existing row in a disposable SQL test database.
// It is a test resource, not a product coordination capability. The caller
// must Close it; cancellation also ends the transaction. No connection,
// transaction, SQL executor or stored value is exposed.
type FixtureRecordLock interface {
	// Close rolls back and closes the connection. It is safe to call more
	// than once or concurrently, and preserves any first cleanup error.
	Close() error
}

// HoldFixtureRecord locks a row only when its key and value match exactly.
// The table is a lowercase ASCII identifier of at most 63 bytes and the key
// is 1..255 bytes, as required by the SQL driver schema. expected must be
// non-nil; its bytes are bound as a parameter and are never returned or logged.
// The connection must be explicit; the context is bounded to 300 seconds.
// A missing or different row is ErrInvalidFixture, with the native cause
// retained. Every failed construction closes its partial resources.
func HoldFixtureRecord(ctx context.Context, driver, dsn, table string, key, expected []byte) (lock FixtureRecordLock, err error) {
	if !fixtureServiceIdentifier(table) || len(key) == 0 || len(key) > 255 || expected == nil {
		return nil, ErrInvalidFixture
	}
	bounded, cancel, err := fixtureContext(ctx)
	if err != nil {
		return nil, err
	}
	resource := &fixtureRecordLock{cancel: cancel}
	defer func() {
		if err != nil {
			err = errors.Join(err, resource.Close())
		}
	}()
	engine, err := fixtureSQLEngine(driver, dsn)
	if err != nil {
		return nil, err
	}
	resource.connection, err = sql.Open(engine, dsn)
	if err != nil {
		return nil, err
	}
	resource.transaction, err = resource.connection.BeginTx(bounded, nil)
	if err != nil {
		return nil, err
	}
	query := fmt.Sprintf("SELECT 1 FROM \"%s\" WHERE nkey = $1 AND nvalue = $2 FOR UPDATE", table)
	if driver == "mysql" {
		query = fmt.Sprintf("SELECT 1 FROM `%s` WHERE nkey = ? AND nvalue = ? FOR UPDATE", table)
	}
	var present int
	if err = resource.transaction.QueryRowContext(bounded, query, key, expected).Scan(&present); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errors.Join(ErrInvalidFixture, err)
		}
		return nil, err
	}
	return resource, nil
}

type fixtureRecordLock struct {
	connection  *sql.DB
	transaction *sql.Tx
	cancel      context.CancelFunc
	closeOnce   sync.Once
	closeErr    error
}

func (r *fixtureRecordLock) Close() error {
	r.closeOnce.Do(func() {
		if r.transaction != nil {
			err := r.transaction.Rollback()
			// Context cancellation can already have rolled this transaction
			// back. There is no commit path for this fixture.
			if !errors.Is(err, sql.ErrTxDone) {
				r.closeErr = errors.Join(r.closeErr, err)
			}
		}
		if r.connection != nil {
			r.closeErr = errors.Join(r.closeErr, r.connection.Close())
		}
		r.cancel()
	})
	return r.closeErr
}
