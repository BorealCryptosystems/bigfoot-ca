//go:build !nobadger && !nobadgerv2

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import "github.com/smallstep/nosql/database"

// TransactionScope describes this driver's existing transaction boundary.
func (db *DB) TransactionScope() database.TransactionScope {
	if db == nil {
		return database.UnavailableTransactions
	}
	return database.ExclusiveFileTransactions
}

var _ database.DurableStore = (*DB)(nil)
