//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"

	"github.com/smallstep/nosql/database"
)

// ClaimValueSize retains the existing 16-byte random suffix used to recognize
// this write after a lost response. It performs no I/O or health check.
func (db *DB) ClaimValueSize(plainBytes int) (int, error) {
	if db == nil || plainBytes <= 0 || plainBytes > database.MaxBoundedGetValueBytes-database.MaxConditionalClaimSuffixBytes {
		return 0, errors.New("invalid claimed record size")
	}
	return plainBytes + database.MaxConditionalClaimSuffixBytes, nil
}

func (db *DB) encodeClaim(value []byte) ([]byte, error) {
	size, err := db.ClaimValueSize(len(value))
	if err != nil {
		return nil, err
	}
	encoded := make([]byte, size)
	copy(encoded, value)
	if _, err := rand.Read(encoded[len(value):]); err != nil {
		return nil, err
	}
	return encoded, nil
}

func (db *DB) claimedContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if db == nil || db.db == nil || ctx == nil {
		return nil, nil, errors.New("claimed record store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	query, cancel := context.WithTimeout(ctx, database.DefaultSQLOperationTimeout)
	return query, cancel, nil
}

// InsertClaimedContext inserts the value and its existing correlation suffix
// once. An observation after error never converts that error into success.
func (db *DB) InsertClaimedContext(ctx context.Context, bucket, key, value []byte) (bool, error) {
	query, cancel, err := db.claimedContext(ctx)
	if err != nil {
		return false, err
	}
	defer cancel()
	encoded, err := db.encodeClaim(value)
	if err != nil {
		return false, err
	}
	changed, err := db.InsertIfAbsentContext(query, bucket, key, encoded)
	return db.observeClaimWrite(bucket, key, encoded, changed, err)
}

// InsertObservedContext stores the exact value, including JSON record bytes.
func (db *DB) InsertObservedContext(ctx context.Context, bucket, key, value []byte) (bool, error) {
	query, cancel, err := db.claimedContext(ctx)
	if err != nil {
		return false, err
	}
	defer cancel()
	if len(value) == 0 {
		return false, errors.New("empty observed record")
	}
	changed, err := db.InsertIfAbsentContext(query, bucket, key, value)
	return db.observeClaimWrite(bucket, key, value, changed, err)
}

// ReplaceClaimedContext compares the exact old bytes, then stores the new
// value and a fresh suffix. It never repeats a conditional replacement.
func (db *DB) ReplaceClaimedContext(ctx context.Context, bucket, key, oldValue, newValue []byte) (bool, error) {
	if len(oldValue) == 0 {
		return false, errors.New("empty previous claimed record")
	}
	if err := database.ValidateRecord(bucket, key, oldValue); err != nil {
		return false, err
	}
	query, cancel, err := db.claimedContext(ctx)
	if err != nil {
		return false, err
	}
	defer cancel()
	encoded, err := db.encodeClaim(newValue)
	if err != nil {
		return false, err
	}
	changed, err := db.ReplaceIfEqualContext(query, bucket, key, oldValue, encoded)
	return db.observeClaimWrite(bucket, key, encoded, changed, err)
}

func (db *DB) observeClaimWrite(bucket, key, expected []byte, changed bool, writeErr error) (bool, error) {
	if writeErr == nil {
		return changed, nil
	}
	// Invalid records never cause a follow-up read. A valid failed write is
	// observed on the same pool, under the existing independent time bound.
	if err := database.ValidateRecord(bucket, key, expected); err != nil || len(expected) == 0 {
		return false, writeErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), database.DefaultSQLOperationTimeout)
	defer cancel()
	actual, readErr := db.GetBoundedContext(ctx, bucket, key, len(expected))
	return readErr == nil && bytes.Equal(actual, expected), writeErr
}

// GetObservedContext preserves the existing bounded read timeout and bytes.
func (db *DB) GetObservedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	query, cancel, err := db.claimedContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	return db.GetBoundedContext(query, bucket, key, limit)
}

var _ database.ClaimedRecords = (*DB)(nil)
