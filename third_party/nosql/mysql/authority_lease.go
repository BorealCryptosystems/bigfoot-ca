//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/smallstep/nosql/database"
)

type authorityLease struct {
	db         *DB
	conn       *sql.Conn
	name       string
	connection int64
	mu         sync.Mutex
	closed     bool
}

// AcquireAuthorityLease keeps a MySQL named lock on one pinned connection.
// Its name includes the actual SQL database and the configured CA identity.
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
	if err := conn.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&namespace); err != nil {
		return closeOnError(err)
	}
	material := append([]byte(namespace+"\x00"), identity...)
	digest := sha256.Sum256(material)
	name := "bfmtc-" + hex.EncodeToString(digest[:28])
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 0)", name).
		Scan(&acquired); err != nil {
		return closeOnError(err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return closeOnError(errors.New("MTC authority is active on another SQL session"))
	}
	var connection int64
	if err := conn.QueryRowContext(ctx, "SELECT CONNECTION_ID()").
		Scan(&connection); err != nil {
		return closeOnError(err)
	}
	return &authorityLease{
		db: db, conn: conn, name: name, connection: connection,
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
	var connection int64
	var owner sql.NullInt64
	if err := lease.conn.QueryRowContext(ctx,
		"SELECT CONNECTION_ID(), IS_USED_LOCK(?)", lease.name).
		Scan(&connection, &owner); err != nil {
		return fmt.Errorf("MTC SQL authority lease lost: %w", err)
	}
	if connection != lease.connection || !owner.Valid ||
		owner.Int64 != lease.connection {
		return errors.New("MTC SQL authority lease changed server session or owner")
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
	var released sql.NullInt64
	err := lease.conn.QueryRowContext(ctx,
		"SELECT RELEASE_LOCK(?)", lease.name).Scan(&released)
	if err == nil && (!released.Valid || released.Int64 != 1) {
		err = errors.New("MTC SQL named lock was not held")
	}
	return errors.Join(err, lease.conn.Close())
}
