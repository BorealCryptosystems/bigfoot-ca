// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "errors"

const (
	// MaxListPageEntries bounds one page of key-value migration input.
	MaxListPageEntries = 128
	// MaxListPageValueBytes bounds one record returned by ListPage. SQL drivers
	// fetch one extra byte and reject an oversized value before allocating it.
	MaxListPageValueBytes = 4 << 20
	// MaxListPageBytes bounds the aggregate values retained by one page.
	MaxListPageBytes = 32 << 20
	// MaxBoundedGetValueBytes is the largest single PoP startup record.
	MaxBoundedGetValueBytes = 4 << 20
)

// ValidateBoundedGet rejects an unbounded point read before the driver query.
func ValidateBoundedGet(key []byte, maxValueBytes int) error {
	if len(key) == 0 || len(key) > 255 || maxValueBytes <= 0 ||
		maxValueBytes > MaxBoundedGetValueBytes {
		return errors.New("invalid bounded get")
	}
	return nil
}

// ValidateListPage rejects requests that could allocate an unbounded page.
// The 255-byte cursor limit matches the SQL key column used by this module.
func ValidateListPage(after []byte, limit, maxValueBytes int) error {
	if len(after) > 255 || limit <= 0 || limit > MaxListPageEntries ||
		maxValueBytes <= 0 || maxValueBytes > MaxListPageValueBytes ||
		maxValueBytes > MaxListPageBytes/limit {
		return errors.New("invalid bounded list page")
	}
	return nil
}
