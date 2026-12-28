//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"

	"github.com/smallstep/nosql/database"
)

// GetBounded reads one value without transferring an oversized BYTEA to Go.
func (db *DB) GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	return db.GetBoundedContext(context.Background(), bucket, key, maxValueBytes)
}

// GetBoundedContext reads a value with caller cancellation and the configured
// operation deadline, without opening a new connection pool.
func (db *DB) GetBoundedContext(ctx context.Context, bucket, key []byte, maxValueBytes int) (value []byte, err error) {
	if err := database.ValidateContextBoundedGet(ctx, key, maxValueBytes); err != nil {
		return nil, err
	}
	ctx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { value, err = database.FinishContextRead(ctx, value, err) }()
	query := fmt.Sprintf("SELECT substring(nvalue from 1 for $1) FROM %s WHERE nkey = $2",
		quoteIdentifier(string(bucket)))
	err = db.db.QueryRowContext(ctx, query, maxValueBytes+1, key).Scan(&value)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: bounded key is absent", database.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read bounded value: %w", err)
	}
	if len(value) > maxValueBytes {
		return nil, fmt.Errorf("bounded value exceeds limit")
	}
	return value, nil
}

// ACMETransactionalSQL identifies the shared SQL transaction capability even
// when an application opens this driver directly without its CA wrapper.
func (*DB) ACMETransactionalSQL() bool { return true }

// ListPage returns a bounded page after the exclusive key cursor. PostgreSQL
// truncates values in the query, so an oversized row cannot be loaded into
// Go memory before rejection.
func (db *DB) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	return db.ListPageContext(context.Background(), bucket, after, limit, maxValueBytes)
}

// ListPageContext preserves bounded query semantics and uses the caller's
// context on the existing pool. It does not use an owner's reserved session.
func (db *DB) ListPageContext(ctx context.Context, bucket, after []byte,
	limit, maxValueBytes int,
) (entries []*database.Entry, err error) {
	if err := database.ValidateContextListPage(ctx, after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	ctx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { entries, err = database.FinishContextPage(ctx, entries, err) }()
	query := fmt.Sprintf(
		"SELECT nkey, substring(nvalue from 1 for $1) FROM %s",
		quoteIdentifier(string(bucket)),
	)
	args := []any{maxValueBytes + 1}
	if len(after) != 0 {
		query += " WHERE nkey > $2 ORDER BY nkey LIMIT $3"
		args = append(args, after, limit)
	} else {
		query += " ORDER BY nkey LIMIT $2"
		args = append(args, limit)
	}
	rows, err := db.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query bounded page: %w", err)
	}
	defer rows.Close()
	entries = make([]*database.Entry, 0, limit)
	for rows.Next() {
		var key, value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("read bounded page: %w", err)
		}
		if len(key) == 0 || len(key) > 255 ||
			len(value) > maxValueBytes ||
			len(after) != 0 && bytes.Compare(key, after) <= 0 {
			return nil, fmt.Errorf("bounded page contains invalid row")
		}
		entries = append(entries, &database.Entry{
			Bucket: bucket, Key: key, Value: value,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read bounded page: %w", err)
	}
	return entries, nil
}
