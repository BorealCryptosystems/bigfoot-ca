//go:build nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "errors"

// EnablePostgreSQLSLHProofCertificateIndex refuses PostgreSQL when the build
// omits pgx. Local backends remain available through the ordinary gate.
func (db *DB) EnablePostgreSQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	return nil, errors.New("SLH proof PostgreSQL backend is unavailable in this build")
}
