// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"bytes"
	"context"
	"errors"
)

// ConditionalRecords exposes one-statement conditional writes and bounded
// reads on an already open store. It never opens another pool or retries a
// write after an uncertain outcome. A non-nil error is never a success.
type ConditionalRecords interface {
	InsertIfAbsentContext(context.Context, []byte, []byte, []byte) (bool, error)
	ReplaceIfEqualContext(context.Context, []byte, []byte, []byte, []byte) (bool, error)
	GetBoundedContext(context.Context, []byte, []byte, int) ([]byte, error)
	ScanRangeContext(context.Context, []byte, RangeOptions, func(*Entry) error) error
}

// RangeOptions selects binary keys from First (inclusive) to Last (exclusive).
// A nil Last leaves the upper bound open. Limit bounds the number
// of rows visited. Values are bounded before transfer from the database.
// The visitor owns each row's byte slices; its first error stops the scan.
// The visitor must not reenter the same store (its connection can be occupied).
// A successful scan visits at most Limit rows and does not imply completeness.
type RangeOptions struct {
	First         []byte
	Last          []byte
	Limit         int64
	MaxValueBytes int
}

// ValidateRecord bounds conditional write inputs before a driver operation.
func ValidateRecord(bucket, key, value []byte) error {
	if err := ValidateBoundedGet(key, MaxBoundedGetValueBytes); err != nil {
		return err
	}
	if len(bucket) == 0 || len(bucket) > 63 || value == nil || len(value) > MaxBoundedGetValueBytes {
		return errors.New("invalid conditional record")
	}
	for i, c := range bucket {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return errors.New("invalid conditional table name")
		}
	}
	return nil
}

// ValidateRange rejects invalid key intervals and unbounded value requests.
func ValidateRange(bucket []byte, options RangeOptions) error {
	if err := ValidateRecord(bucket, options.First, []byte{}); err != nil {
		return err
	}
	if options.Last != nil {
		if err := ValidateBoundedGet(options.Last, options.MaxValueBytes); err != nil {
			return err
		}
	}
	if err := ValidateBoundedGet(options.First, options.MaxValueBytes); err != nil {
		return err
	}
	if options.Limit <= 0 || options.Last != nil && bytes.Compare(options.First, options.Last) >= 0 {
		return errors.New("invalid record range")
	}
	return nil
}
