//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const maxBlobBytes = 1<<16 - 1
const maxMediumBlobBytes = 1<<24 - 1
const maxF4ValueBytes = 4 << 20

func sqlValueTypeCapacity(columnType string) int {
	switch strings.ToLower(columnType) {
	case "blob":
		return maxBlobBytes
	case "mediumblob":
		return maxMediumBlobBytes
	case "longblob":
		return int(^uint(0) >> 1)
	default:
		return 0
	}
}

func validCapacityTable(bucket []byte) bool {
	if len(bucket) == 0 || len(bucket) > 255 {
		return false
	}
	for _, char := range bucket {
		valid := char >= 'a' && char <= 'z' ||
			char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || char == '_'
		if !valid {
			return false
		}
	}
	return true
}

func (db *DB) valueColumnType(ctx context.Context,
	bucket []byte,
) (string, error) {
	var columnType, nullable string
	err := db.db.QueryRowContext(ctx, `SELECT COLUMN_TYPE, IS_NULLABLE
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?
		AND COLUMN_NAME = 'nvalue'`, string(bucket)).Scan(&columnType, &nullable)
	if err != nil || nullable != "YES" ||
		sqlValueTypeCapacity(columnType) == 0 {
		return "", fmt.Errorf("incompatible SQL value column for %s: %w",
			bucket, errors.Join(err, errors.New("unsupported type or nullability")))
	}
	return strings.ToLower(columnType), nil
}

// EnsureValueCapacity checks the actual MySQL nvalue column before a signer
// can write a bounded result. Only an offline initialization handle may
// enlarge a BLOB. DDL outcome uncertainty is resolved by schema read-back.
func (db *DB) EnsureValueCapacity(bucket []byte, requiredBytes int,
	migrate bool,
) error {
	if db == nil || db.db == nil || !validCapacityTable(bucket) ||
		requiredBytes <= 0 || requiredBytes > maxF4ValueBytes {
		return errors.New("invalid MySQL value capacity request")
	}
	ctx, cancel := db.operationContext()
	defer cancel()
	if err := db.verifyTable(ctx, bucket); err != nil {
		return err
	}
	columnType, err := db.valueColumnType(ctx, bucket)
	if err != nil {
		return err
	}
	if sqlValueTypeCapacity(columnType) >= requiredBytes {
		return nil
	}
	if !migrate || db.schemaValidationOnly {
		return fmt.Errorf("SQL table %s has %s; at least %d value bytes are required",
			bucket, columnType, requiredBytes)
	}
	statement := fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN nvalue MEDIUMBLOB NULL",
		quoteIdentifier(string(bucket)))
	_, alterErr := db.db.ExecContext(ctx, statement)
	// A timeout can occur after MySQL has committed DDL. The read-back uses a
	// fresh operation context so an expired ALTER context cannot hide success.
	checkCtx, checkCancel := db.operationContext()
	defer checkCancel()
	if err := db.verifyTable(checkCtx, bucket); err != nil {
		return fmt.Errorf("MySQL value capacity outcome is uncertain: %w",
			errors.Join(alterErr, err))
	}
	columnType, err = db.valueColumnType(checkCtx, bucket)
	if err != nil || sqlValueTypeCapacity(columnType) < requiredBytes {
		return fmt.Errorf("MySQL value capacity outcome is uncertain: %w",
			errors.Join(alterErr, err,
				errors.New("value column remains too small")))
	}
	return nil
}
