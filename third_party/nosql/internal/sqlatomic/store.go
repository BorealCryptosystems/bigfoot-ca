// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package sqlatomic implements bounded transaction callbacks for SQL drivers.
// It is internal to NoSQL; consumers never receive a native SQL handle.
package sqlatomic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/smallstep/nosql/database"
)

// Dialect supplies syntax and native whole-transaction abort classification.
type Dialect struct {
	PostgreSQL       bool
	Quote            func(string) string
	Aborted          func(error) bool
	ClosedConnection error
}

// Run invokes action once, with a consistent snapshot and serializable writes.
// Serialization failures are returned to the caller, never replayed here.
func Run(ctx context.Context, db *sql.DB, d Dialect, timeout time.Duration, l database.TransactionLimits, write bool, action func(*Transaction) error) (err error) {
	if ctx == nil || db == nil || d.Quote == nil || l.Validate() != nil || l.MaxKeyBytes > 1024 || l.MaxValueBytes > database.MaxBoundedGetValueBytes || action == nil || timeout <= 0 {
		return database.ErrInvalidTransaction
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return err
	}
	level := sql.LevelRepeatableRead
	if write {
		level = sql.LevelSerializable
	}
	options := &sql.TxOptions{Isolation: level, ReadOnly: !write}
	native, err := db.BeginTx(ctx, options)
	// A pooled connection can close before the driver checks its liveness.
	// Replace it at most once, before a read callback and under the original
	// deadline. Never repeat a write, callback or commit.
	if !write && err != nil && d.ClosedConnection != nil && errors.Is(err, d.ClosedConnection) && ctx.Err() == nil {
		native, err = db.BeginTx(ctx, options)
	}
	if err != nil {
		return errors.Join(database.ErrTransactionNotStarted, err)
	}
	defer native.Rollback()
	t := &Transaction{native: native, ctx: ctx, dialect: d, limits: l, writable: write}
	defer func() { t.native = nil }()
	err = action(t)
	if err = errors.Join(err, t.failure, ctx.Err()); err != nil {
		// Only a native storage failure can establish an abort. A callback
		// cannot manufacture this guarantee by returning a driver-shaped error.
		if d.Aborted != nil && d.Aborted(t.failure) {
			if rollback := native.Rollback(); rollback == nil || errors.Is(rollback, sql.ErrTxDone) {
				return errors.Join(database.ErrTransactionAborted, err)
			}
		}
		return err
	}
	// Only an explicit server abort has a known outcome. Connection failures,
	// cancellation and all other commit errors retain their uncertainty.
	err = native.Commit()
	if d.Aborted != nil && d.Aborted(err) {
		return errors.Join(database.ErrTransactionAborted, err)
	}
	return err
}

type Transaction struct {
	native             *sql.Tx
	ctx                context.Context
	dialect            Dialect
	limits             database.TransactionLimits
	writable, visiting bool
	failure            error
}

func (t *Transaction) failed(err error) error {
	if err != nil && t.failure == nil {
		t.failure = err
	}
	return err
}
func (t *Transaction) check() error {
	if t.native == nil {
		return database.ErrTransactionClosed
	}
	if t.failure != nil {
		return t.failure
	}
	if t.visiting {
		return t.failed(database.ErrInvalidTransaction)
	}
	return t.failed(t.ctx.Err())
}

// ValidTable limits new atomic SQL tables to one portable identifier.
func ValidTable(table []byte) bool {
	if len(table) == 0 || len(table) > 63 {
		return false
	}
	for _, c := range table {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func (t *Transaction) name(table []byte) error {
	if err := t.check(); err != nil {
		return err
	}
	if !ValidTable(table) {
		return t.failed(database.ErrInvalidTransaction)
	}
	return nil
}
func (t *Transaction) key(key []byte) error {
	if err := t.check(); err != nil {
		return err
	}
	if len(key) == 0 || len(key) > t.limits.MaxKeyBytes {
		return t.failed(database.ErrInvalidTransaction)
	}
	return nil
}
func (t *Transaction) parameter(n int) string {
	if t.dialect.PostgreSQL {
		return "$" + strconv.Itoa(n)
	}
	return "?"
}
func (t *Transaction) TableExists(table []byte) (bool, error) {
	if err := t.name(table); err != nil {
		return false, err
	}
	query := "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=? AND table_type='BASE TABLE')"
	if t.dialect.PostgreSQL {
		query = "SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=$1 AND table_type='BASE TABLE')"
	}
	var exists bool
	err := t.native.QueryRowContext(t.ctx, query, string(table)).Scan(&exists)
	return exists, t.failed(err)
}
func (t *Transaction) table(table []byte) error {
	exists, err := t.TableExists(table)
	if err != nil {
		return err
	}
	if !exists {
		return t.failed(database.ErrTableNotFound)
	}
	return nil
}
func (t *Transaction) CreateTable(table []byte) error {
	if err := t.name(table); err != nil {
		return err
	}
	if !t.writable {
		return t.failed(database.ErrTransactionReadOnly)
	}
	exists, err := t.TableExists(table)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	// Schema preparation is separate; MySQL DDL cannot belong to this callback.
	return t.failed(database.ErrOpNotSupported)
}
func (t *Transaction) Get(table, key []byte) ([]byte, error) {
	v, n, err := t.GetPrefix(table, key, t.limits.MaxValueBytes)
	if err != nil {
		return nil, err
	}
	if n > int64(t.limits.MaxValueBytes) {
		return nil, t.failed(database.ErrRecordTooLarge)
	}
	return v, nil
}
func (t *Transaction) GetPrefix(table, key []byte, max int) ([]byte, int64, error) {
	if err := t.key(key); err != nil {
		return nil, 0, err
	}
	if max < 0 || max > t.limits.MaxValueBytes {
		return nil, 0, t.failed(database.ErrInvalidTransaction)
	}
	if err := t.table(table); err != nil {
		return nil, 0, err
	}
	query := fmt.Sprintf("SELECT SUBSTRING(nvalue,1,%s),OCTET_LENGTH(nvalue) FROM %s WHERE nkey=%s", t.parameter(1), t.dialect.Quote(string(table)), t.parameter(2))
	var value []byte
	var length sql.NullInt64
	err := t.native.QueryRowContext(t.ctx, query, max, key).Scan(&value, &length)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, database.ErrNotFound
	}
	if err != nil {
		return nil, 0, t.failed(err)
	}
	if !length.Valid || length.Int64 < 0 {
		return nil, 0, t.failed(database.ErrInvalidTransaction)
	}
	return append([]byte{}, value...), length.Int64, nil
}
func (t *Transaction) write(table, key []byte) error {
	if err := t.key(key); err != nil {
		return err
	}
	if !t.writable {
		return t.failed(database.ErrTransactionReadOnly)
	}
	return t.table(table)
}
func (t *Transaction) Set(table, key, value []byte) error {
	if err := t.write(table, key); err != nil {
		return err
	}
	if len(value) > t.limits.MaxValueBytes {
		return t.failed(database.ErrRecordTooLarge)
	}
	query := fmt.Sprintf("INSERT INTO %s(nkey,nvalue) VALUES (%s,%s)", t.dialect.Quote(string(table)), t.parameter(1), t.parameter(2))
	if t.dialect.PostgreSQL {
		query += " ON CONFLICT(nkey) DO UPDATE SET nvalue=EXCLUDED.nvalue"
	} else {
		query += " ON DUPLICATE KEY UPDATE nvalue=VALUES(nvalue)"
	}
	_, err := t.native.ExecContext(t.ctx, query, key, append([]byte{}, value...))
	return t.failed(err)
}
func (t *Transaction) Del(table, key []byte) error {
	if err := t.write(table, key); err != nil {
		return err
	}
	_, err := t.native.ExecContext(t.ctx, fmt.Sprintf("DELETE FROM %s WHERE nkey=%s", t.dialect.Quote(string(table)), t.parameter(1)), key)
	return t.failed(err)
}
