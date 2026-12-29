//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"errors"

	"github.com/smallstep/nosql/database"
)

// TransactionScope describes this driver's existing transaction boundary.
func (db *DB) TransactionScope() database.TransactionScope {
	if db == nil {
		return database.UnavailableTransactions
	}
	return database.SharedTransactions
}

var _ database.DurableStore = (*DB)(nil)

// EnsureValueCapacity validates BYTEA tables without DDL when migrate is false.
// PostgreSQL's admitted BYTEA representation supports these bounded records.
func (db *DB) EnsureValueCapacity(bucket []byte, requiredBytes int, migrate bool) error {
	if db == nil || db.db == nil || requiredBytes <= 0 || requiredBytes > database.MaxBoundedGetValueBytes ||
		migrate && db.schemaValidationOnly {
		return errors.New("invalid value capacity request")
	}
	if err := database.ValidateBoundedGet(bucket, requiredBytes); err != nil {
		return err
	}
	if migrate {
		return db.CreateTable(bucket)
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	return db.verifyTable(ctx, bucket)
}

// VerifyValueTransportCapacity validates the requested record limit.
// There is no separate client/server packet ceiling for the admitted bound.
func (db *DB) VerifyValueTransportCapacity(maxValueBytes int) error {
	if db == nil || db.db == nil || maxValueBytes <= 0 || maxValueBytes > database.MaxBoundedGetValueBytes {
		return errors.New("invalid transport capacity request")
	}
	return nil
}

var _ database.ValueCapacity = (*DB)(nil)
