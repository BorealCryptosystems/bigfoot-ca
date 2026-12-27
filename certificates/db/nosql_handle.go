// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "github.com/smallstep/nosql/database"

// NoSQLDB returns the borrowed nosql handle for identity checks at the storage
// boundary. It does not transfer ownership or expose a native connection.
// Operations and closure must continue through this configured owner.
func (db *DB) NoSQLDB() database.DB {
	if db == nil {
		return nil
	}
	return db.DB
}
