//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"fmt"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/sqlatomic"
)

func (db *DB) EnsureTransactionCapacity(table []byte, l database.TransactionLimits, prepare bool) error {
	if db == nil || db.db == nil || !sqlatomic.ValidTable(table) || l.Validate() != nil || l.MaxKeyBytes > 1024 || l.MaxValueBytes > database.MaxBoundedGetValueBytes || prepare && db.schemaValidationOnly {
		return database.ErrInvalidTransaction
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	if prepare {
		if _, err := db.db.ExecContext(ctx, fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s(nkey BYTEA NOT NULL,nvalue BYTEA,PRIMARY KEY(nkey))", quoteIdentifier(string(table)))); err != nil {
			return err
		}
	}
	if err := db.verifyTable(ctx, table); err != nil {
		return err
	}
	var checks int
	if err := db.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='c'`, quoteIdentifier(string(table))).Scan(&checks); err != nil {
		return fmt.Errorf("inspect atomic constraints: %w", err)
	}
	// Legacy tables have a 255-byte constraint. Never claim wider capacity or
	// silently remove their constraints while opening a registry.
	if checks != 0 {
		return database.ErrInvalidStoreLayout
	}
	if err := db.VerifyValueTransportCapacity(l.MaxValueBytes); err != nil {
		return fmt.Errorf("atomic value transport: %w", err)
	}
	return nil
}
