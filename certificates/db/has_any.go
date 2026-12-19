// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "errors"

// HasAny delegates an existence check to the configured nosql driver. It
// never treats an unavailable inspection capability as an empty table.
func (db *DB) HasAny(table []byte) (bool, error) {
	if db == nil || db.DB == nil || len(table) == 0 {
		return false, errors.New("authority table inspection is unavailable")
	}
	inspector, ok := db.DB.(interface {
		HasAny([]byte) (bool, error)
	})
	if !ok {
		return false, errors.New("authority table inspection is unsupported by the configured backend")
	}
	return inspector.HasAny(table)
}
