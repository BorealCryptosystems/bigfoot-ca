// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "errors"

var ErrInvalidStoreLayout = errors.New("invalid store layout")

// ErrJournalReplayRequired means a read-only open cannot inspect committed
// state yet. It never authorizes truncation or rewriting an unverified store.
var ErrJournalReplayRequired = errors.New("journal replay required before inspection")

// FlatKeyspaceOptions maps an existing unprefixed keyspace to one logical
// table. No table marker or key prefix is written. A different logical table
// is unavailable; this does not authorize converting a multi-table database.
type FlatKeyspaceOptions struct {
	Table        []byte
	ReadOnly     bool
	ExistingOnly bool
	// BorrowedReadLock is only for an inspection whose caller already owns an
	// exclusive OS lock covering every store user. It preserves the Windows
	// read-only driver behavior; it never disables a writer's native lock.
	BorrowedReadLock bool
}

func (options FlatKeyspaceOptions) Validate() error {
	if len(options.Table) == 0 || len(options.Table) > 255 ||
		options.BorrowedReadLock && !options.ReadOnly {
		return ErrInvalidTransaction
	}
	return nil
}
