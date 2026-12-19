// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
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
