// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"

	"github.com/smallstep/nosql/database"
)

const maxEABIndexIDBytes = 255

// This is the capacity of MySQL's existing BLOB value column. It is a
// logical limit for every supported ACME store, measured after JSON encoding.
const maxEABRecordBytes = 65535

func (db *DB) getEABBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if db == nil || db.db == nil {
		return nil, errors.New("EAB store is unavailable")
	}
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("EAB store requires bounded point reads")
	}
	return getter.GetBounded(bucket, key, maxValueBytes)
}
