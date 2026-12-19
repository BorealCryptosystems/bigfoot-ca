//go:build !nobbolt

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"errors"

	bolt "go.etcd.io/bbolt"
)

// HasOnlyTable inspects the complete local namespace without mutation.
func (db *DB) HasOnlyTable(table []byte) (bool, error) {
	if db == nil || db.db == nil || !validLocalTableName(table) {
		return false, errors.New("invalid local table inventory")
	}
	var seen bool
	unexpected := errors.New("unexpected local table")
	err := db.db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			if seen || bucket == nil || !bytes.Equal(name, table) {
				return unexpected
			}
			seen = true
			return nil
		})
	})
	if errors.Is(err, unexpected) {
		return false, nil
	}
	return seen && err == nil, err
}
