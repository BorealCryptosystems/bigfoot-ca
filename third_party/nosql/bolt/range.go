//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"bytes"
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
	bolt "go.etcd.io/bbolt"
)

// ScanRangeContext visits keys in [First, Last) on the existing connection.
// Values outside that interval are not copied. The visitor owns its slices;
// an error or cancellation stops the scan. Native lock waits cannot be canceled.
func (db *DB) ScanRangeContext(ctx context.Context, bucket []byte,
	options database.RangeOptions, visit func(*database.Entry) error,
) error {
	if db == nil || db.db == nil || ctx == nil || visit == nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := database.ValidateRange(bucket, options); err != nil {
		return err
	}
	bucket = bytes.Clone(bucket)
	first, last := bytes.Clone(options.First), bytes.Clone(options.Last)
	err := db.db.View(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := db.getBucket(tx, bucket)
		if err != nil {
			return err
		}
		cursor := b.Cursor()
		key, value := cursor.Seek(first)
		for count := int64(0); key != nil && count < options.Limit; count++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if last != nil && bytes.Compare(key, last) >= 0 {
				break
			}
			if len(key) == 0 || len(key) > 255 || value == nil || len(value) > options.MaxValueBytes {
				return errors.New("invalid or oversized range record")
			}
			if err := visit(&database.Entry{
				Bucket: bytes.Clone(bucket),
				Key:    bytes.Clone(key),
				Value:  bytes.Clone(value),
			}); err != nil {
				return err
			}
			key, value = cursor.Next()
		}
		return ctx.Err()
	})
	return errors.Join(err, ctx.Err())
}
