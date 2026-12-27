//go:build nobadger || nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import "github.com/smallstep/nosql/database"

func OpenFlatKeyspace(string, database.FlatKeyspaceOptions) (database.AtomicStore, error) {
	return nil, database.ErrOpNotSupported
}
