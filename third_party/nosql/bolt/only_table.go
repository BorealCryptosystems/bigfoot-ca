//go:build !nobbolt

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"errors"

	bolt "go.etcd.io/bbolt"
)

// HasOnlyTable inspects the complete local namespace without mutation.
func (db *DB) HasOnlyTable(table []byte) (bool, error) {
	return db.HasOnlyTables(table)
}

// HasOnlyTables requires exactly the named tables, including empty tables.
// Names must be distinct and valid. No values are loaded or changed.
func (db *DB) HasOnlyTables(tables ...[]byte) (bool, error) {
	if db == nil || db.db == nil || len(tables) == 0 {
		return false, errors.New("invalid local table inventory")
	}
	allowed := make(map[string]bool, len(tables))
	for _, table := range tables {
		if _, duplicate := allowed[string(table)]; duplicate || !validLocalTableName(table) {
			return false, errors.New("invalid local table inventory")
		}
		allowed[string(table)] = true
	}
	seen := 0
	unexpected := errors.New("unexpected local table")
	err := db.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			if bucket == nil || !allowed[string(name)] {
				return unexpected
			}
			seen++
			return nil
		})
	})
	if errors.Is(err, unexpected) {
		return false, nil
	}
	return seen == len(tables) && err == nil, err
}
