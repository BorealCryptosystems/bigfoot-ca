//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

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
		query := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s(nkey VARBINARY(1024) NOT NULL,nvalue MEDIUMBLOB NULL,PRIMARY KEY(nkey)) ENGINE=InnoDB", quoteIdentifier(string(table)))
		if _, err := db.db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("prepare atomic table: %w", err)
		}
	}
	if err := db.verifyTable(ctx, table); err != nil {
		return err
	}

	// A prefix primary key aliases different logical keys with equal prefixes.
	// Require the whole nkey and no additional unique index for upsert semantics.
	var primary, incompatible int
	if err := db.db.QueryRowContext(ctx, `SELECT
        COALESCE(SUM(INDEX_NAME='PRIMARY' AND COLUMN_NAME='nkey' AND SEQ_IN_INDEX=1 AND SUB_PART IS NULL),0),
        COALESCE(SUM(NON_UNIQUE=0 AND (INDEX_NAME<>'PRIMARY' OR COLUMN_NAME<>'nkey' OR SEQ_IN_INDEX<>1 OR SUB_PART IS NOT NULL)),0)
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?`, string(table)).Scan(&primary, &incompatible); err != nil {
		return fmt.Errorf("inspect atomic key uniqueness: %w", err)
	}
	if primary != 1 || incompatible != 0 {
		return database.ErrInvalidStoreLayout
	}
	var capacity int
	if err := db.db.QueryRowContext(ctx, `SELECT CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME='nkey'`, string(table)).Scan(&capacity); err != nil {
		return fmt.Errorf("inspect atomic key capacity: %w", err)
	}
	if capacity < l.MaxKeyBytes {
		return database.ErrRecordTooLarge
	}
	kind, err := db.valueColumnType(ctx, table)
	if err != nil {
		return err
	}
	if sqlValueTypeCapacity(kind) < l.MaxValueBytes {
		return database.ErrRecordTooLarge
	}
	return db.VerifyValueTransportCapacity(l.MaxValueBytes)
}
