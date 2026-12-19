//go:build nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import "errors"

// EnableMySQLSLHProofCertificateIndex refuses MySQL when this build omits its
// driver. Other proof backends remain available.
func (db *DB) EnableMySQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	return nil, errors.New("SLH proof MySQL backend is unavailable in this build")
}
