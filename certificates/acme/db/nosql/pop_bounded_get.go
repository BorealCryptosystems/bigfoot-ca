// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"

	"github.com/smallstep/nosql/database"
)

type boundedPointGetter interface {
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
}

func (db *DB) getPoPBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("ACME PoP store requires bounded point reads")
	}
	return getter.GetBounded(bucket, key, maxValueBytes)
}
