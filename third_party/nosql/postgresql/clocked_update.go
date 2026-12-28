//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import "github.com/smallstep/nosql/database"

var _ database.ClockedUpdater = (*DB)(nil)

// UpdateWithClock uses Update's existing server-clock predicates and native
// atomic transaction, including its bounded serialization-abort handling.
// It neither substitutes a local clock nor adds another retry layer.
func (db *DB) UpdateWithClock(tx *database.Tx) error {
	return db.Update(tx)
}
