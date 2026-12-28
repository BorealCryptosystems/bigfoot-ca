// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"strings"

	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/database"
)

// OpenFlatKeyspace opens a store whose existing format has no table prefixes.
// It never falls back to another layout or driver. The returned callbacks use
// options.Table as a logical binding, while preserving the physical key bytes.
func OpenFlatKeyspace(driver, path string, options database.FlatKeyspaceOptions) (database.AtomicStore, error) {
	if path == "" || options.Validate() != nil {
		return nil, database.ErrInvalidTransaction
	}
	switch strings.ToLower(driver) {
	case BadgerDriver, BadgerV1Driver:
		return badgerV1.OpenFlatKeyspace(path, options)
	case BadgerV2Driver:
		return badgerV2.OpenFlatKeyspace(path, options)
	default:
		return nil, database.ErrOpNotSupported
	}
}
