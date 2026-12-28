// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "errors"

var ErrInvalidSnapshot = errors.New("invalid private store snapshot")

// SnapshotLimits bounds a complete logical inventory. MaxRows includes one
// marker per table. MaxBytes counts table names, keys and values per row,
// including the table name for each marker. Both limits must be positive.
type SnapshotLimits struct {
	MaxRows  int
	MaxBytes int
}

func (limits SnapshotLimits) Validate() error {
	if limits.MaxRows <= 0 || limits.MaxBytes <= 0 {
		return ErrInvalidSnapshot
	}
	return nil
}

// SnapshotRows owns all returned bytes. Empty tables are represented by an
// empty map. A failed read never returns a partial inventory. Values may
// contain secrets and must not be included in logs or public diagnostics.
type SnapshotRows = map[string]map[string][]byte
