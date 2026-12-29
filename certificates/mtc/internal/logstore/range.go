// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package logstore

import (
	"bytes"
	"context"

	"github.com/smallstep/nosql/database"
)

// ScanRangeContext translates a logical inclusive/exclusive interval before
// reading the owner's store. An open upper bound remains confined to this log.
// The visitor owns the returned bytes and must not reenter the owner's store.
// Success visits at most Limit rows; it does not establish completeness.
func (s *DB) ScanRangeContext(ctx context.Context, table []byte,
	options database.RangeOptions, visit func(*database.Entry) error,
) error {
	if ctx == nil || visit == nil {
		return ErrScope
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := database.ValidateRange(table, options); err != nil {
		return err
	}
	first, err := s.key(table, options.First)
	if err != nil {
		return err
	}
	scoped := s.tables[string(table)]
	var last []byte
	if options.Last != nil {
		last, err = s.key(table, options.Last)
		if err != nil {
			return err
		}
	} else if scoped {
		last = prefixEnd(s.prefix[:])
	}
	physical := database.RangeOptions{
		First:         first,
		Last:          last,
		Limit:         options.Limit,
		MaxValueBytes: options.MaxValueBytes,
	}
	return s.store.ScanRangeContext(ctx, table, physical, func(entry *database.Entry) error {
		if entry == nil || !bytes.Equal(entry.Bucket, table) {
			return ErrScope
		}
		key := entry.Key
		if scoped {
			if !bytes.HasPrefix(key, s.prefix[:]) {
				return ErrScope
			}
			key = key[prefixBytes:]
		}
		if len(key) == 0 || len(key) > maxLogicalKeyBytes ||
			bytes.Compare(key, options.First) < 0 ||
			options.Last != nil && bytes.Compare(key, options.Last) >= 0 {
			return ErrScope
		}
		return visit(&database.Entry{
			Bucket: bytes.Clone(table),
			Key:    bytes.Clone(key),
			Value:  entry.Value,
		})
	})
}
