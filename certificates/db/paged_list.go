// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// ListPage exposes a bounded, exclusive-cursor read for offline migrations.
// Service code must not substitute an unbounded List when a driver lacks it.
func (db *DB) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if db == nil || db.DB == nil {
		return nil, errors.New("bounded list store is unavailable")
	}
	pager, ok := db.DB.(interface {
		ListPage(bucket, after []byte,
			limit, maxValueBytes int) ([]*database.Entry, error)
	})
	if !ok {
		return nil, errors.New("bounded list is unavailable for this backend")
	}
	return pager.ListPage(bucket, after, limit, maxValueBytes)
}

// ListPageContext forwards bounded paging through the owning nosql capability.
// It refuses a missing capability instead of dropping the caller's context.
func (db *DB) ListPageContext(ctx context.Context, bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateContextListPage(ctx, after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	if db == nil || db.DB == nil {
		return nil, errors.New("bounded list store is unavailable")
	}
	pager, ok := db.DB.(database.ContextPager)
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	return pager.ListPageContext(ctx, bucket, after, limit, maxValueBytes)
}

// ScanRangeContext forwards a bounded key interval to the owned nosql store.
// Filtering happens before values leave the driver; callers must not replace
// it with a page read followed by filtering potentially unrelated records.
func (db *DB) ScanRangeContext(ctx context.Context, bucket []byte,
	options database.RangeOptions, visit func(*database.Entry) error,
) error {
	if ctx == nil || visit == nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := database.ValidateRange(bucket, options); err != nil {
		return err
	}
	if db == nil || db.DB == nil {
		return errors.New("bounded range store is unavailable")
	}
	reader, ok := db.DB.(interface {
		ScanRangeContext(context.Context, []byte, database.RangeOptions,
			func(*database.Entry) error) error
	})
	if !ok {
		return database.ErrOpNotSupported
	}
	return reader.ScanRangeContext(ctx, bucket, options, visit)
}
