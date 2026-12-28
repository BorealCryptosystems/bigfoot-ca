//go:build !nobadger && !nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import "github.com/smallstep/nosql/database"

// beginOperation keeps the native handle alive until the caller releases the
// read lock. Reads and writes remain concurrent; only Open and Close exclude
// them. Callers must not acquire this lock recursively through another method.
func (db *DB) beginOperation() error {
	if db == nil {
		return database.ErrTransactionClosed
	}
	db.lifecycle.RLock()
	if db.db == nil {
		db.lifecycle.RUnlock()
		return database.ErrTransactionClosed
	}
	return nil
}
