// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

// sqlBackend recognizes only built-in SQL adapters. Disabled drivers alias
// the same NotSupportedDB type, including in builds without either driver.
func sqlBackend(store nosql.DB) string {
	if _, disabled := store.(*database.NotSupportedDB); disabled {
		return ""
	}
	if driver, ok := store.(*mysql.DB); ok && driver != nil {
		return nosql.MySQLDriver
	}
	if driver, ok := store.(*postgresql.DB); ok && driver != nil {
		return nosql.PostgreSQLDriver
	}
	return ""
}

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
	switch sqlBackend(db.DB) {
	case nosql.MySQLDriver:
		driver, ok := db.DB.(interface{ EnsureValueCapacity([]byte, int, bool) error })
		if !ok {
			return errors.New("MySQL value capacity preflight unavailable")
		}
		return driver.EnsureValueCapacity(table, requiredBytes, migrate)
	case nosql.PostgreSQLDriver:
		// verifyTable accepts only a permanent table with BYTEA nvalue and
		// the required primary key. PostgreSQL BYTEA supports this bound.
		return db.DB.CreateTable(table)
	default:
		return errors.New("classic SQL value capacity requires PostgreSQL or MySQL")
	}
}

// VerifyACMESQLTransportCapacity checks packet and strict-mode policy where
// the SQL driver has such limits. PostgreSQL has no MySQL packet setting.
func (db *DB) VerifyACMESQLTransportCapacity(maxValueBytes int) error {
	if db == nil || db.DB == nil || maxValueBytes <= 0 ||
		maxValueBytes > 4<<20 {
		return errors.New("invalid SQL transport capacity preflight")
	}
	switch sqlBackend(db.DB) {
	case nosql.MySQLDriver:
		verifier, ok := db.DB.(interface {
			VerifyACMETransportCapacity(int) error
		})
		if !ok {
			return errors.New("MySQL ACME transport preflight is unavailable")
		}
		return verifier.VerifyACMETransportCapacity(maxValueBytes)
	case nosql.PostgreSQLDriver:
		return nil
	default:
		return errors.New("ACME transport capacity needs PostgreSQL or MySQL")
	}
}
