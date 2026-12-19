//go:build !nobadger && !nobadgerv1

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"

	badger "github.com/dgraph-io/badger"
	"github.com/smallstep/nosql/database"
)

// GetBounded checks Badger's value size before materializing it.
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
		if item.ValueSize() > int64(maxValueBytes) {
			return errors.New("bounded value exceeds limit")
		}
		value, err = item.ValueCopy(nil)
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
				len(key) == 0 || len(key) > 255 ||
				item.ValueSize() > int64(maxValueBytes) {
				return errors.New("bounded page contains invalid row")
			}
			value, err := item.ValueCopy(nil)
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
