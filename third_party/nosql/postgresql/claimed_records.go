//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// ClaimValueSize retains the existing verbatim record encoding. It does not
// open a connection, query the store, or certify its availability.
func (db *DB) ClaimValueSize(plainBytes int) (int, error) {
	if db == nil || plainBytes <= 0 || plainBytes > database.MaxBoundedGetValueBytes {
		return 0, errors.New("invalid claimed record size")
	}
	return plainBytes, nil
}

// InsertClaimedContext retains the original value and uncertain-error refusal.
func (db *DB) InsertClaimedContext(ctx context.Context, bucket, key, value []byte) (bool, error) {
	if _, err := db.ClaimValueSize(len(value)); err != nil {
		return false, err
	}
	return db.InsertIfAbsentContext(ctx, bucket, key, value)
}

// InsertObservedContext preserves exact record bytes, without a readback retry.
func (db *DB) InsertObservedContext(ctx context.Context, bucket, key, value []byte) (bool, error) {
	return db.InsertClaimedContext(ctx, bucket, key, value)
}

// ReplaceClaimedContext retains the existing one-byte consumed marker when
// supplied by the caller; no suffix or new record format is introduced.
func (db *DB) ReplaceClaimedContext(ctx context.Context, bucket, key, oldValue, newValue []byte) (bool, error) {
	if len(oldValue) == 0 {
		return false, errors.New("empty previous claimed record")
	}
	if _, err := db.ClaimValueSize(len(newValue)); err != nil {
		return false, err
	}
	return db.ReplaceIfEqualContext(ctx, bucket, key, oldValue, newValue)
}

// GetObservedContext returns the stored bytes under the configured driver bound.
func (db *DB) GetObservedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return db.GetBoundedContext(ctx, bucket, key, limit)
}

var _ database.ClaimedRecords = (*DB)(nil)
