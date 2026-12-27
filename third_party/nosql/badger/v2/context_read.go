//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"
	"github.com/smallstep/nosql/database"
)

// GetBoundedContext preserves the native pre-copy bound and checks cancellation
// around the local read. Native lock acquisition is not interruptible.
func (db *DB) GetBoundedContext(ctx context.Context, bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateContextBoundedGet(ctx, key, maxValueBytes); err != nil {
		return nil, err
	}
	value, err := db.GetBounded(bucket, key, maxValueBytes)
	return database.FinishContextRead(ctx, value, err)
}
