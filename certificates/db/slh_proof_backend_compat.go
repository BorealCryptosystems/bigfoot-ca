// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"
	"github.com/smallstep/nosql"
)

// NewPostgreSQLSLHProofReplayStore retains explicit driver selection while all
// replay operations use the common qualified nosql capability.
func NewPostgreSQLSLHProofReplayStore(owner *DB, driver, dataSource, databaseName string) (*sharedSLHProofStore, error) {
	if driver != nosql.PostgreSQLDriver {
		return nil, errors.New("SLH proof requested driver does not match")
	}
	return newSharedSLHProofReplayStore(owner, driver, dataSource, databaseName)
}

// EnablePostgreSQLSLHProofCertificateIndex selects the named configured owner.
func (db *DB) EnablePostgreSQLSLHProofCertificateIndex(dataSource, databaseName string) (SLHProofReplayStore, error) {
	return db.EnableSharedSLHProofCertificateIndex(nosql.PostgreSQLDriver, dataSource, databaseName)
}

// EnableMySQLSLHProofCertificateIndex selects the named configured owner.
func (db *DB) EnableMySQLSLHProofCertificateIndex(dataSource, databaseName string) (SLHProofReplayStore, error) {
	return db.EnableSharedSLHProofCertificateIndex(nosql.MySQLDriver, dataSource, databaseName)
}

// MySQLSLHProofValueRequirements retains the public storage bounds.
func MySQLSLHProofValueRequirements() []SQLValueRequirement {
	return SharedSLHProofValueRequirements()
}

// EnsureMySQLSLHProofCapacity retains the public capacity preflight.
func (db *DB) EnsureMySQLSLHProofCapacity(migrate bool) error {
	return db.EnsureSharedSLHProofCapacity(migrate)
}
