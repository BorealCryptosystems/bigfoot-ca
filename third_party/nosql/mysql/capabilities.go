//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import "github.com/smallstep/nosql/database"

// TransactionScope describes this driver's existing transaction boundary.
func (db *DB) TransactionScope() database.TransactionScope {
	if db == nil {
		return database.UnavailableTransactions
	}
	return database.SharedTransactions
}

var _ database.DurableStore = (*DB)(nil)

// VerifyValueTransportCapacity checks packet and strict-mode settings.
func (db *DB) VerifyValueTransportCapacity(maxValueBytes int) error {
	return db.VerifyACMETransportCapacity(maxValueBytes)
}

var _ database.ValueCapacity = (*DB)(nil)
