//go:build !nobadger && !nobadgerv2

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"context"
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

// ListPage merges binary keys after an exclusive cursor. Values outside the
// requested page are not copied. The persisted length-prefixed format remains
// unchanged; see scanRange for its bounded candidate selection.
func (db *DB) ListPage(bucket, after []byte,
	limit, maxValueBytes int,
) ([]*database.Entry, error) {
	if err := database.ValidateListPage(after, limit, maxValueBytes); err != nil {
		return nil, err
	}
	entries := make([]*database.Entry, 0, limit)
	err := db.scanRange(context.Background(), bucket, after, nil, false, int64(limit), maxValueBytes,
		func(entry *database.Entry) error {
			entries = append(entries, entry)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// ScanRangeContext visits only keys in [First, Last) on one native snapshot.
// Key selection precedes value copying. Cancellation and visitor errors stop
// the scan; native lock acquisition itself is not interruptible.
func (db *DB) ScanRangeContext(ctx context.Context, bucket []byte,
	options database.RangeOptions, visit func(*database.Entry) error,
) error {
	if ctx == nil || visit == nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := database.ValidateRange(bucket, options); err != nil {
		return err
	}
	return db.scanRange(ctx, bucket, options.First, options.Last, true,
		options.Limit, options.MaxValueBytes, visit)
}

// The length is stored before key bytes. Merge at most 255 candidates, each
// at most 255 bytes, rather than loading or sorting a table. One iterator
// checks invalid length groups, then seeks once per supported length and
// advances only the selected candidate. Values are never prefetched.
func (db *DB) scanRange(ctx context.Context, bucket, first, last []byte,
	inclusive bool, limit int64, maxValueBytes int, visit func(*database.Entry) error,
) error {
	if db == nil || db.db == nil {
		return database.ErrInvalidTransaction
	}
	bucket = bytes.Clone(bucket)
	first = bytes.Clone(first)
	last = bytes.Clone(last)
	prefix, err := badgerEncode(bucket)
	if err != nil {
		return err
	}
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
			if err := ctx.Err(); err != nil {
				return err
			}
			oversized := append(bytes.Clone(prefix), byte(low), 1)
			iterator.Seek(oversized)
			if iterator.Valid() && bytes.HasPrefix(iterator.Item().Key(), oversized[:len(prefix)+1]) {
				return errors.New("bounded page contains oversized key")
			}
		}
		candidate := func(length int, cursor []byte, inclusive bool) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			group := append(bytes.Clone(prefix), byte(length), 0)
			seek := append(bytes.Clone(group), cursor...)
			iterator.Seek(seek)
			if !inclusive && iterator.ValidForPrefix(group) && bytes.Equal(iterator.Item().Key(), seek) {
				iterator.Next()
			}
			if !iterator.ValidForPrefix(group) {
				return nil, nil
			}
			actualBucket, key, err := fromBadgerKey(iterator.Item().Key())
			if err != nil || !bytes.Equal(actualBucket, bucket) || len(key) != length || (bytes.Compare(key, cursor) < 0 || !inclusive && bytes.Equal(key, cursor)) {
				return nil, errors.New("bounded page contains invalid key")
			}
			if last != nil && bytes.Compare(key, last) >= 0 {
				return nil, nil
			}
			return bytes.Clone(key), nil
		}
		var candidates [256][]byte
		for length := 1; length < len(candidates); length++ {
			candidates[length], err = candidate(length, first, inclusive)
			if err != nil {
				return err
			}
		}
		for count := int64(0); count < limit; count++ {
			if err := ctx.Err(); err != nil {
				return err
			}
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
			if err := visit(&database.Entry{
				Bucket: bytes.Clone(bucket),
				Key:    bytes.Clone(key),
				Value:  value,
			}); err != nil {
				return err
			}
			if count+1 < limit {
				candidates[selected], err = candidate(selected, key, false)
				if err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	})
	return errors.Join(err, ctx.Err())
}
