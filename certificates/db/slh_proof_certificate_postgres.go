//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql/postgresql"
)

// EnablePostgreSQLSLHProofCertificateIndex enables the shared certificate
// index and atomic replay store on the configured PostgreSQL database. It
// retains no JWS or private key in the certificate index.
func (db *DB) EnablePostgreSQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	if db == nil || db.DB == nil {
		return nil, errors.New("SLH proof PostgreSQL database is unavailable")
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	if db.slhProofCertificateIndex.Load() ||
		db.activeSLHProofSQLIndex() != nil {
		return nil, errors.New("SLH proof certificate index is already enabled")
	}
	store, err := NewPostgreSQLSLHProofReplayStore(db,
		"postgresql", dataSource, databaseName)
	if err != nil {
		return nil, err
	}
	for _, table := range [][]byte{
		slhProofCertificateTable,
		slhProofCertificatePathTable,
	} {
		if err := db.CreateTable(table); err != nil {
			_ = store.Close()
			return nil, errors.New("SLH proof PostgreSQL certificate table is unavailable")
		}
	}
	driver, ok := db.DB.(*postgresql.DB)
	if !ok || driver == nil || driver.ValidateProofPathIndex() != nil {
		_ = store.Close()
		return nil, errors.New("SLH proof PostgreSQL certificate path index is unavailable")
	}
	db.slhProofPostgreSQL = store
	db.slhProofCertificateIndex.Store(true)
	return store, nil
}
