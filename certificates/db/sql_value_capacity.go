// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql/database"
)

// EnsureClassicSQLValueCapacity checks one physical value column for the
// maximum serialized ACME or CA record. A service handle may only inspect;
// an offline initialization handle may migrate a MySQL BLOB to MEDIUMBLOB.
func (db *DB) EnsureClassicSQLValueCapacity(table []byte,
	requiredBytes int, migrate bool,
) error {
	if db == nil || db.DB == nil || requiredBytes <= 0 ||
		requiredBytes > 4<<20 ||
		migrate && db.SQLSchemaValidationOnly() {
		return errors.New("invalid SQL value capacity preflight")
	}
	capacity, ok := db.DB.(database.ValueCapacity)
	if !ok {
		return database.ErrOpNotSupported
	}
	return capacity.EnsureValueCapacity(table, requiredBytes, migrate)
}

// VerifyACMESQLTransportCapacity checks packet and strict-mode policy where
// the SQL driver has such limits. PostgreSQL has no MySQL packet setting.
func (db *DB) VerifyACMESQLTransportCapacity(maxValueBytes int) error {
	if db == nil || db.DB == nil || maxValueBytes <= 0 ||
		maxValueBytes > 4<<20 {
		return errors.New("invalid SQL transport capacity preflight")
	}
	capacity, ok := db.DB.(database.ValueCapacity)
	if !ok {
		return database.ErrOpNotSupported
	}
	return capacity.VerifyValueTransportCapacity(maxValueBytes)
}
