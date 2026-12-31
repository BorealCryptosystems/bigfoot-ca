// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import "time"

// LocalKeyspaceOptions describes an existing application's local layout.
// FileName is a single path component used by file-backed stores. Table binds
// unprefixed directory stores to one logical table; file-backed stores retain
// native buckets, which the caller creates within a Modify transaction.
type LocalKeyspaceOptions struct {
	FileName     string
	Table        []byte
	ReadOnly     bool
	ExistingOnly bool
	// LockTimeout bounds a native file lock wait and must be positive.
	LockTimeout time.Duration
	// BorrowedReadLock requires ReadOnly and an exclusive OS lock already
	// held by the caller covering all users. It preserves directory-store
	// inspection on Windows; it never bypasses a writer's native lock.
	BorrowedReadLock bool
}
