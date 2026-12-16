//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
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
	var backend int64
	if err := lease.conn.QueryRowContext(ctx,
		"SELECT pg_backend_pid()").Scan(&backend); err != nil {
		return fmt.Errorf("MTC SQL authority lease lost: %w", err)
	}
	if backend != lease.backend {
		return errors.New("MTC SQL authority lease changed server session")
	}
	return nil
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
