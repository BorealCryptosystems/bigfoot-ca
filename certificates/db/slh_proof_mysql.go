//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql/mysql"
)

// EnableMySQLSLHProofCertificateIndex selects the MySQL multi-instance proof
// backend. Tables and value capacity must already have been prepared offline;
// a service handle never widens a BLOB or creates a missing schema.
func (db *DB) EnableMySQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	if db == nil || db.DB == nil || dataSource == "" {
		return nil, errors.New("SLH proof MySQL database is unavailable")
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	if db.slhProofCertificateIndex.Load() ||
		db.activeSLHProofSQLIndex() != nil {
		return nil, errors.New("SLH proof certificate index is already enabled")
	}
	driver, ok := db.DB.(*mysql.DB)
	if !ok || driver == nil || !db.SQLSchemaValidationOnly() {
		return nil, errors.New("SLH proof MySQL driver does not match")
	}
	if !db.matchesProofSource(dataSource, databaseName) {
		return nil, errors.New("SLH proof MySQL configuration differs from the authority")
	}
	for _, table := range [][]byte{
		slhProofReplayTable,
		slhProofCertificateTable,
		slhProofCertificatePathTable,
		slhProofHandleTable,
	} {
		exists, err := driver.TableExists(table)
		if err != nil || !exists {
			return nil, errors.New("SLH proof MySQL table is unavailable")
		}
	}
	if err := db.EnsureMySQLSLHProofCapacity(false); err != nil {
		return nil, err
	}
	store := &sqlProofStore{
		database: db,
		records:  driver,
		format:   mysqlProofFormat,
	}
	db.slhProofMySQL = store
	db.slhProofCertificateIndex.Store(true)
	return store, nil
}
