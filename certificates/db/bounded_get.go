// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql/database"
)

// GetBounded delegates a point read only to a driver that can bound the
// value before it is copied into the CA process.
func (db *DB) GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if db == nil || db.DB == nil {
		return nil, errors.New("bounded point store is unavailable")
	}
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	getter, ok := db.DB.(interface {
		GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
	})
	if !ok {
		return nil, errors.New("bounded point read is unavailable for this backend")
	}
	return getter.GetBounded(bucket, key, maxValueBytes)
}
