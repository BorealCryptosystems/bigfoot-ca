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

// ListPage merges the first eligible key from each supported key length.
// Badger's persisted key prefix encodes length before bytes, so its native
// order is not the binary order required by the exclusive page cursor.
// The existing format is unchanged. One iterator performs 256 size checks,
// at most 255 initial candidate seeks, then at most limit-1 candidate advances.
// Only returned values are materialized. Candidate keys occupy at most
// 255*255 bytes. Each candidate lookup uses one Seek and at most one Next.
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
	entries := make([]*database.Entry, 0, limit)
	err = db.db.View(func(txn *badger.Txn) error {
		if _, err := txn.Get(prefix); err != nil {
			return err
		}
		options := badger.DefaultIteratorOptions
		options.PrefetchValues = false
		iterator := txn.NewIterator(options)
		defer iterator.Close()

		// The length is little endian. A nonzero high byte identifies a key
		// outside the 255-byte paging contract, whatever its low byte.
		for low := 0; low < 256; low++ {
			oversized := append(bytes.Clone(prefix), byte(low), 1)
			iterator.Seek(oversized)
			if iterator.Valid() && bytes.HasPrefix(iterator.Item().Key(), oversized[:len(prefix)+1]) {
				return errors.New("bounded page contains oversized key")
			}
		}
		candidate := func(length int, cursor []byte) ([]byte, error) {
			group := append(bytes.Clone(prefix), byte(length), 0)
			seek := append(bytes.Clone(group), cursor...)
			iterator.Seek(seek)
			if iterator.ValidForPrefix(group) && bytes.Equal(iterator.Item().Key(), seek) {
				iterator.Next()
			}
			if !iterator.ValidForPrefix(group) {
				return nil, nil
			}
			actualBucket, key, err := fromBadgerKey(iterator.Item().Key())
			if err != nil || !bytes.Equal(actualBucket, bucket) || len(key) != length || bytes.Compare(key, cursor) <= 0 {
				return nil, errors.New("bounded page contains invalid key")
			}
			return bytes.Clone(key), nil
		}
		var candidates [256][]byte
		for length := 1; length < len(candidates); length++ {
			candidates[length], err = candidate(length, after)
			if err != nil {
				return err
			}
		}
		for len(entries) < limit {
			selected := 0
			for length := 1; length < len(candidates); length++ {
				if candidates[length] != nil && (selected == 0 || bytes.Compare(candidates[length], candidates[selected]) < 0) {
					selected = length
				}
			}
			if selected == 0 {
				break
			}
			key := candidates[selected]
			encoded, err := toBadgerKey(bucket, key)
			if err != nil {
				return err
			}
			item, err := txn.Get(encoded)
			if err != nil {
				return err
			}
			value, err := copyBoundedValue(item, maxValueBytes)
			if err != nil {
				return err
			}
			entries = append(entries, &database.Entry{
				Bucket: bucket,
				Key:    key,
				Value:  value,
			})
			if len(entries) < limit {
				candidates[selected], err = candidate(selected, key)
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}
