//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/smallstep/nosql/database"
)

func (db *DB) recordContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if db == nil || db.db == nil || ctx == nil {
		return nil, nil, errors.New("record store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	timeout := db.operationTimeout
	if timeout <= 0 {
		timeout = database.DefaultSQLOperationTimeout
	}
	query, cancel := context.WithTimeout(ctx, timeout)
	return query, cancel, nil
}

// InsertIfAbsentContext inserts one key once. Existing records are untouched.
func (db *DB) InsertIfAbsentContext(ctx context.Context, bucket, key, value []byte) (bool, error) {
	if err := database.ValidateRecord(bucket, key, value); err != nil {
		return false, err
	}
	queryCtx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return false, err
	}
	defer cancel()
	query := fmt.Sprintf("INSERT INTO %s (nkey, nvalue) VALUES ($1, $2) ON CONFLICT (nkey) DO NOTHING", quoteIdentifier(string(bucket)))
	result, err := db.db.ExecContext(queryCtx, query, key, value)
	return conditionalWriteResult(result, err)
}

// ReplaceIfEqualContext replaces one exact value. An absent key or mismatch
// returns false,nil. Equal old/new values are rejected to keep affected-row
// semantics identical across drivers; callers must request an actual change.
func (db *DB) ReplaceIfEqualContext(ctx context.Context, bucket, key, oldValue, newValue []byte) (bool, error) {
	if err := database.ValidateRecord(bucket, key, newValue); err != nil {
		return false, err
	}
	if oldValue == nil || len(oldValue) > database.MaxBoundedGetValueBytes || bytes.Equal(oldValue, newValue) {
		return false, errors.New("invalid conditional replacement")
	}
	queryCtx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return false, err
	}
	defer cancel()
	query := fmt.Sprintf("UPDATE %s SET nvalue=$1 WHERE nkey=$2 AND nvalue=$3", quoteIdentifier(string(bucket)))
	result, err := db.db.ExecContext(queryCtx, query, newValue, key, oldValue)
	return conditionalWriteResult(result, err)
}

func conditionalWriteResult(result sql.Result, err error) (bool, error) {
	if err != nil {
		return false, fmt.Errorf("conditional write failed: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("conditional outcome unavailable: %w", err)
	}
	switch count {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, errors.New("invalid conditional row count")
	}
}

// ScanRangeContext streams a bounded binary-key range on the existing pool.
// It stops immediately on an oversized value, cancellation or visitor error.
func (db *DB) ScanRangeContext(ctx context.Context, bucket []byte, options database.RangeOptions, visit func(*database.Entry) error) (retErr error) {
	if err := database.ValidateRange(bucket, options); err != nil {
		return err
	}
	if visit == nil {
		return errors.New("record visitor is absent")
	}
	queryCtx, cancel, err := db.recordContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	query := fmt.Sprintf("SELECT substring(nkey from 1 for 256), substring(nvalue from 1 for $1) FROM %s WHERE nkey >= $2", quoteIdentifier(string(bucket)))
	args := []any{options.MaxValueBytes + 1, options.First}
	if options.Last != nil {
		query += " AND nkey < $3 ORDER BY nkey LIMIT $4"
		args = append(args, options.Last, options.Limit)
	} else {
		query += " ORDER BY nkey LIMIT $3"
		args = append(args, options.Limit)
	}
	rows, err := db.db.QueryContext(queryCtx, query, args...)
	if err != nil {
		return fmt.Errorf("query record range: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, rows.Close()) }()
	previous := []byte(nil)
	for rows.Next() {
		if err := queryCtx.Err(); err != nil {
			return err
		}
		var key, value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return fmt.Errorf("read record range: %w", err)
		}
		if len(key) == 0 || len(key) > 255 || len(value) > options.MaxValueBytes ||
			bytes.Compare(key, options.First) < 0 || options.Last != nil && bytes.Compare(key, options.Last) >= 0 ||
			previous != nil && bytes.Compare(key, previous) <= 0 {
			return errors.New("invalid or oversized range record")
		}
		previous = bytes.Clone(key)
		entry := &database.Entry{Bucket: bytes.Clone(bucket), Key: key, Value: value}
		if err := visit(entry); err != nil {
			return err
		}
	}
	return errors.Join(rows.Err(), queryCtx.Err())
}

var _ database.ConditionalRecords = (*DB)(nil)
