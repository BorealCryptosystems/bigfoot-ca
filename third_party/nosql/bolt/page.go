//go:build !nobbolt

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"
	bolt "go.etcd.io/bbolt"
)

// GetBounded checks the mapped value length before cloning it.
func (db *DB) GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	var value []byte
	err := db.db.View(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		stored := b.Get(key)
		if stored == nil {
			return database.ErrNotFound
		}
		if len(stored) > maxValueBytes {
			return errors.New("bounded value exceeds limit")
		}
		value = cloneBytes(stored)
		return nil
	})
	return value, err
}

// ListPage reads at most limit entries after the exclusive key cursor.
func (db *DB) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateListPage(after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	entries := make([]*database.Entry, 0, limit)
	err := db.db.View(func(tx *bolt.Tx) error {
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		cursor := b.Cursor()
		var key, value []byte
		if len(after) == 0 {
			key, value = cursor.First()
		} else {
			key, value = cursor.Seek(after)
			if bytes.Equal(key, after) {
				key, value = cursor.Next()
			}
		}
		for ; key != nil && len(entries) < limit; key, value = cursor.Next() {
			if len(key) == 0 || len(key) > 255 || len(value) > maxValueBytes {
				return errors.New("bounded page contains invalid row")
			}
			entries = append(entries, &database.Entry{
				Bucket: bucket,
				Key:    cloneBytes(key),
				Value:  cloneBytes(value),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}
