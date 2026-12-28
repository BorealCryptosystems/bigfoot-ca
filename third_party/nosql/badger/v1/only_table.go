//go:build !nobadger && !nobadgerv1

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"

	"github.com/dgraph-io/badger"
)

// HasOnlyTable inspects every visible local key without mutation.
func (db *DB) HasOnlyTable(table []byte) (bool, error) {
	if err := db.beginOperation(); err != nil {
		return false, err
	}
	defer db.lifecycle.RUnlock()
	if !validLocalTableName(table) {
		return false, errors.New("invalid local table inventory")
	}
	sentinel, err := badgerEncode(table)
	if err != nil {
		return false, err
	}
	var valid, seen bool
	err = db.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		it := txn.NewIterator(opts)
		defer it.Close()
		valid = true
		for it.Rewind(); it.Valid(); it.Next() {
			key := it.Item().Key()
			if !bytes.HasPrefix(key, sentinel) {
				valid = false
				return nil
			}
			if bytes.Equal(key, sentinel) {
				if seen || it.Item().ValueSize() != 0 {
					valid = false
					return nil
				}
				seen = true
				continue
			}
			bucket, _, err := fromBadgerKey(key)
			if err != nil || !bytes.Equal(bucket, table) {
				valid = false
				return nil
			}
		}
		return nil
	})
	return valid && seen && err == nil, err
}
