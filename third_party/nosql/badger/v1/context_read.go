//go:build !nobadger && !nobadgerv1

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

// ListPageContext preserves native cursor and pre-copy bounds. Local native
// lock acquisition is not interruptible; an observed cancellation drops the page.
func (db *DB) ListPageContext(ctx context.Context, bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateContextListPage(ctx, after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	entries, err := db.ListPage(bucket, after, limit, maxValueBytes)
	return database.FinishContextPage(ctx, entries, err)
}

// GetContext checks cancellation around a native complete-value read.
// Native lock acquisition and value copying are not interruptible.
func (db *DB) GetContext(ctx context.Context, bucket, key []byte) ([]byte, error) {
	if err := database.ValidateContextGet(ctx); err != nil {
		return nil, err
	}
	value, err := db.Get(bucket, key)
	return database.FinishContextRead(ctx, value, err)
}
