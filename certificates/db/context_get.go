// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// GetContext forwards a complete-value read without dropping cancellation.
// Consumers requiring a pre-copy bound must use GetBoundedContext instead.
func (db *DB) GetContext(ctx context.Context, bucket, key []byte) ([]byte, error) {
	if err := database.ValidateContextGet(ctx); err != nil {
		return nil, err
	}
	if db == nil || db.DB == nil {
		return nil, errors.New("read store is unavailable")
	}
	return database.ReadContext(ctx, db.DB, bucket, key)
}
