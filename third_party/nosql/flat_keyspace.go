// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"github.com/smallstep/nosql/database"
)

// OpenFlatKeyspace opens a store whose existing format has no table prefixes.
// It never falls back to another layout or driver. The returned callbacks use
// options.Table as a logical binding, while preserving the physical key bytes.
func OpenFlatKeyspace(driver, path string, options database.FlatKeyspaceOptions) (database.AtomicStore, error) {
	if path == "" || options.Validate() != nil {
		return nil, database.ErrInvalidTransaction
	}
	if open := compiledDriver(driver).flat; open != nil {
		return open(path, options)
	}
	return nil, database.ErrOpNotSupported
}
