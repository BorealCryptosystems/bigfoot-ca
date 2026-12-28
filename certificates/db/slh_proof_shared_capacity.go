// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"crypto/sha256"
	"errors"

	"github.com/smallstep/nosql/database"
)

// SharedSLHProofValueRequirements shares proof storage bounds with offline
// initialization. The returned table names are owned by the caller.
func SharedSLHProofValueRequirements() []SQLValueRequirement {
	return []SQLValueRequirement{
		{Table: append([]byte(nil), slhProofReplayTable...), RequiredBytes: 8 + sha256.Size + database.MaxConditionalClaimSuffixBytes},
		{Table: append([]byte(nil), slhProofCertificateTable...), RequiredBytes: maxSLHProofStoredValueBytes},
		{Table: append([]byte(nil), slhProofCertificatePathTable...), RequiredBytes: maxSLHProofStoredValueBytes},
		{Table: append([]byte(nil), slhProofHandleTable...), RequiredBytes: maxSLHProofStoredValueBytes},
	}
}

// EnsureSharedSLHProofCapacity checks every proof-v1 value column and the SQL
// packet/strict-mode policy. migrate may be true only on an offline DDL handle;
// runtime callers must pass false and never change the schema.
func (db *DB) EnsureSharedSLHProofCapacity(migrate bool) error {
	if db == nil || db.DB == nil ||
		migrate && db.SQLSchemaValidationOnly() {
		return errors.New("SLH proof shared nosql capacity preflight is unavailable")
	}
	if database.ScopeOf(db.DB) != database.SharedTransactions {
		return errors.New("SLH proof requires shared nosql transactions")
	}
	for _, table := range SharedSLHProofValueRequirements() {
		if err := db.EnsureClassicSQLValueCapacity(table.Table,
			table.RequiredBytes, migrate); err != nil {
			return errors.New("SLH proof shared nosql value capacity is insufficient")
		}
	}
	if err := db.VerifyACMESQLTransportCapacity(
		maxSLHProofStoredValueBytes); err != nil {
		return errors.New("SLH proof shared nosql transport capacity is insufficient")
	}
	return nil
}
