//go:build !nobadger && !nobadgerv1

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"errors"

	"github.com/dgraph-io/badger"
)

// HasOnlyTable inspects every visible local key without mutation.
func (db *DB) HasOnlyTable(table []byte) (bool, error) {
	return db.HasOnlyTables(table)
}

// HasOnlyTables requires exactly the named tables and their empty sentinels.
// Names must be distinct and valid. Values are not fetched during the scan.
func (db *DB) HasOnlyTables(tables ...[]byte) (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	if len(tables) == 0 {
		return false, errors.New("invalid local table inventory")
	}
	allowed := make(map[string]bool, len(tables))
	sentinels := make(map[string]string, len(tables))
	for _, table := range tables {
		if _, duplicate := allowed[string(table)]; duplicate || !validLocalTableName(table) {
			return false, errors.New("invalid local table inventory")
		}
		encoded, err := badgerEncode(table)
		if err != nil {
			return false, err
		}
		allowed[string(table)] = true
		sentinels[string(encoded)] = string(table)
	}
	seen := make(map[string]bool, len(tables))
	valid := true
	err := db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			key := it.Item().Key()
			if table, sentinel := sentinels[string(key)]; sentinel {
				if seen[table] || it.Item().ValueSize() != 0 {
					valid = false
					return nil
				}
				seen[table] = true
				continue
			}
			bucket, _, err := fromBadgerKey(key)
			if err != nil || !allowed[string(bucket)] {
				valid = false
				return nil
			}
		}
		return nil
	})
	return valid && len(seen) == len(tables) && err == nil, err
}
