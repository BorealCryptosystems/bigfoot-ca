//go:build !nobadger && !nobadgerv2

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"

	badger "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql/database"
)

// Badger v2 subtracts an estimated six-byte value-log header in ValueSize.
// The actual header is at most 21 bytes, so a value at the limit can report
// up to 15 bytes larger. After this conservative precheck, Value may read at
// most max+16 bytes for a valid value pointer; its callback checks the exact
// length before making the caller-owned copy.
const valueSizeEstimateSlack = 15

func copyBoundedValue(item *badger.Item, maxValueBytes int) ([]byte, error) {
	if item.ValueSize() > int64(maxValueBytes)+valueSizeEstimateSlack {
		return nil, errors.New("bounded value exceeds limit")
	}
	var value []byte
	err := item.Value(func(stored []byte) error {
		if len(stored) > maxValueBytes {
			return errors.New("bounded value exceeds limit")
		}
		value = append([]byte(nil), stored...)
		return nil
	})
	return value, err
}

// GetBounded checks Badger's conservative estimate, then exact value size.
func (db *DB) GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	encoded, err := toBadgerKey(bucket, key)
	if err != nil {
		return nil, err
	}
	var value []byte
	err = db.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(encoded)
		if errors.Is(err, badger.ErrKeyNotFound) {
			return database.ErrNotFound
		}
		if err != nil {
			return err
		}
		value, err = copyBoundedValue(item, maxValueBytes)
		return err
	})
	return value, err
}

// ListPage reads at most limit records after the exclusive key cursor.
func (db *DB) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateListPage(after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	prefix, err := badgerEncode(bucket)
	if err != nil {
		return nil, err
	}
	seek := prefix
	if len(after) != 0 {
		seek, err = toBadgerKey(bucket, after)
		if err != nil {
			return nil, err
		}
	}
	entries := make([]*database.Entry, 0, limit)
	err = db.db.View(func(txn *badger.Txn) error {
		if _, err := txn.Get(prefix); err != nil {
			return err
		}
		options := badger.DefaultIteratorOptions
		options.PrefetchValues = false
		iterator := txn.NewIterator(options)
		defer iterator.Close()
		for iterator.Seek(seek); iterator.ValidForPrefix(prefix) &&
			len(entries) < limit; iterator.Next() {
			item := iterator.Item()
			encoded := item.KeyCopy(nil)
			if isBadgerTable(encoded) || len(after) != 0 && bytes.Equal(encoded, seek) {
				continue
			}
			actualBucket, key, err := fromBadgerKey(encoded)
			if err != nil || !bytes.Equal(actualBucket, bucket) ||
				len(key) == 0 || len(key) > 255 {
				return errors.New("bounded page contains invalid row")
			}
			value, err := copyBoundedValue(item, maxValueBytes)
			if err != nil {
				return err
			}
			entries = append(entries, &database.Entry{
				Bucket: bucket, Key: key, Value: value,
			})
		}
		return nil
	})
	return entries, err
}
