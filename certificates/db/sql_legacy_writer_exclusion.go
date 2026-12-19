// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
)

// VerifySQLLegacyWriterExclusion delegates to the concrete SQL driver. It
// checks only the supplied inventory. The operator must separately establish
// that it is exhaustive and that native signers have drained before backfill.
func (db *DB) VerifySQLLegacyWriterExclusion(ctx context.Context,
	migrationPrincipal string, oldPrincipals []string,
) error {
	if db == nil || db.DB == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("SQL writer exclusion requires a SQL handle")
	}
	verifier, ok := db.DB.(interface {
		VerifyLegacyWriterExclusion(context.Context, string, []string) error
	})
	if !ok {
		return errors.New("SQL driver cannot inspect legacy writer exclusion")
	}
	return verifier.VerifyLegacyWriterExclusion(ctx,
		migrationPrincipal, oldPrincipals)
}

// SQLMigrationTargetIdentity is a read-only identity for comparing the
// preflight and DDL connections. It is never an attestation of signer state.
func (db *DB) SQLMigrationTargetIdentity(ctx context.Context) ([]byte, error) {
	if db == nil || db.DB == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("SQL migration target is unavailable")
	}
	inspector, ok := db.DB.(interface {
		MigrationTargetIdentity(context.Context) ([]byte, error)
	})
	if !ok {
		return nil, errors.New("SQL driver cannot identify migration target")
	}
	return inspector.MigrationTargetIdentity(ctx)
}
