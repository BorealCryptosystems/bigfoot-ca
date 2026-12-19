//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/smallstep/nosql/database"
)

type authorityLease struct {
	db      *DB
	conn    *sql.Conn
	key     int64
	backend int64
	mu      sync.Mutex
	closed  bool
}

type authorityLeaseQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (lease *authorityLease) checkHeld(ctx context.Context,
	querier authorityLeaseQuerier,
) error {
	classID := int64(uint32(uint64(lease.key) >> 32))
	objectID := int64(uint32(lease.key))
	var backend int64
	var held bool
	const query = `SELECT pg_backend_pid(), EXISTS (
		SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
		AND pid = pg_backend_pid() AND granted AND mode = 'ExclusiveLock'
		AND classid::bigint = $1 AND objid::bigint = $2 AND objsubid = 1)`
	if err := querier.QueryRowContext(ctx, query, classID, objectID).
		Scan(&backend, &held); err != nil {
		return fmt.Errorf("MTC SQL advisory lock check failed: %w", err)
	}
	if backend != lease.backend || !held {
		return errors.New("MTC SQL advisory lock is not held on its original backend")
	}
	return nil
}

// AcquireAuthorityLease holds a PostgreSQL advisory lock on a pinned
// connection. The key includes the actual database namespace and configured
// authority identity, so another database cannot claim this authority.
func (db *DB) AcquireAuthorityLease(identity []byte) (database.AuthorityLease, error) {
	if db == nil || db.db == nil || !db.schemaValidationOnly || len(identity) == 0 {
		return nil, errors.New("SQL authority lease requires a configured service connection")
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	conn, err := db.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	closeOnError := func(cause error) (database.AuthorityLease, error) {
		return nil, errors.Join(cause, conn.Close())
	}
	var namespace string
	if err := conn.QueryRowContext(ctx, "SELECT current_database()").Scan(&namespace); err != nil {
		return closeOnError(err)
	}
	material := append([]byte(namespace+"\x00"), identity...)
	digest := sha256.Sum256(material)
	key := int64(binary.BigEndian.Uint64(digest[:8]))
	var acquired bool
	var backend int64
	if err := conn.QueryRowContext(ctx,
		"SELECT pg_try_advisory_lock($1), pg_backend_pid()", key).
		Scan(&acquired, &backend); err != nil {
		return closeOnError(err)
	}
	if !acquired {
		return closeOnError(errors.New("MTC authority is active on another SQL session"))
	}
	return &authorityLease{
		db: db, conn: conn, key: key, backend: backend,
	}, nil
}

func (lease *authorityLease) Health() error {
	if lease == nil {
		return errors.New("MTC SQL authority lease is absent")
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return errors.New("MTC SQL authority lease is closed")
	}
	ctx, cancel := lease.db.operationContext()
	defer cancel()
	return lease.checkHeld(ctx, lease.conn)
}

// Update executes the complete authority transaction on the pinned backend
// holding the advisory lock. It does not retry on another pooled connection;
// the caller resolves any uncertain COMMIT from the durable effect record.
func (lease *authorityLease) Update(tx *database.Tx) error {
	if lease == nil || tx == nil || len(tx.Operations) == 0 {
		return errors.New("MTC SQL authority transaction is empty")
	}
	for _, operation := range tx.Operations {
		if operation == nil || operation.Cmd == database.CreateTable ||
			operation.Cmd == database.DeleteTable {
			return errors.New("MTC SQL authority transaction cannot contain DDL")
		}
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return errors.New("MTC SQL authority lease is closed")
	}
	ctx, cancel := lease.db.operationContext()
	defer cancel()
	sqlTx, err := lease.conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("MTC SQL authority transaction could not start: %w", err)
	}
	if err := lease.checkHeld(ctx, sqlTx); err != nil {
		return errors.Join(err, sqlTx.Rollback())
	}
	result, _ := lease.db.updateOnSQLTx(ctx, tx, sqlTx)
	return result
}

func (lease *authorityLease) Close() error {
	if lease == nil {
		return nil
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.closed {
		return nil
	}
	lease.closed = true
	ctx, cancel := lease.db.operationContext()
	defer cancel()
	var released bool
	err := lease.conn.QueryRowContext(ctx,
		"SELECT pg_advisory_unlock($1)", lease.key).Scan(&released)
	if err == nil && !released {
		err = errors.New("MTC SQL advisory lock was not held")
	}
	return errors.Join(err, lease.conn.Close())
}
