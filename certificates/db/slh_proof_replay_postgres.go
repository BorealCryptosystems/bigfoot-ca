//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"

	"github.com/smallstep/nosql/postgresql"
)

type postgreSQLSLHProofReplayStore = sqlProofStore

// NewPostgreSQLSLHProofReplayStore binds replay protection to the existing
// authority pool. The original configuration must match exactly.
func NewPostgreSQLSLHProofReplayStore(database *DB, driver, dataSource,
	databaseName string,
) (*postgreSQLSLHProofReplayStore, error) {
	if database == nil || database.DB == nil || driver != "postgresql" ||
		dataSource == "" {
		return nil, errors.New("SLH proof PostgreSQL backend is not qualified")
	}
	pool, ok := database.DB.(*postgresql.DB)
	if !ok || pool == nil || !database.SQLSchemaValidationOnly() || !pool.ProofSchemaReadOnly() ||
		!database.matchesProofSource(dataSource, databaseName) {
		return nil, errors.New("SLH proof PostgreSQL configuration differs from the authority")
	}
	if err := database.CreateTable(slhProofReplayTable); err != nil {
		return nil, errors.New("SLH proof PostgreSQL replay table is unavailable")
	}
	return &sqlProofStore{
		database: database,
		records:  pool,
		format:   postgresProofFormat,
	}, nil
}
