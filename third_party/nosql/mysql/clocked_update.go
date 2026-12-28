//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import "github.com/smallstep/nosql/database"

var _ database.ClockedUpdater = (*DB)(nil)

// UpdateWithClock uses Update's existing server-clock predicates and native
// atomic transaction. It does not substitute a local clock or retry a batch.
func (db *DB) UpdateWithClock(tx *database.Tx) error {
	return db.Update(tx)
}
