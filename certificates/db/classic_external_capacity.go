// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "fmt"

// ClassicExternalCAValueRequirements shares the external CA bounds with the
// pinned offline initializer.
func ClassicExternalCAValueRequirements() []SQLValueRequirement {
	return []SQLValueRequirement{
		{Table: append([]byte(nil), classicExternalCACertificatesTable...), RequiredBytes: maxClassicExternalCARecordBytes},
		{Table: append([]byte(nil), certsTable...), RequiredBytes: 1 << 20},
		{Table: append([]byte(nil), certsDataTable...), RequiredBytes: 4 << 10},
	}
}

// EnsureClassicExternalCAStoreCapacity checks the exact external CAS receipt,
// leaf and provisioner attribution tables before an ACME signer can start.
func (db *DB) EnsureClassicExternalCAStoreCapacity(migrate bool) error {
	for _, entry := range ClassicExternalCAValueRequirements() {
		if err := db.EnsureClassicSQLValueCapacity(entry.Table,
			entry.RequiredBytes, migrate); err != nil {
			return fmt.Errorf("external CA store table %s: %w",
				entry.Table, err)
		}
	}
	return nil
}
