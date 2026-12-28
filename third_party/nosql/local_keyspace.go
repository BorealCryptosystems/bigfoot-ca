// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/smallstep/nosql/database"
)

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

// OpenLocalKeyspace opens the configured local format without exposing its
// physical selection to the application. No driver or layout fallback occurs.
// Unknown, shared and omitted drivers are refused before filesystem access.
// Invalid options return ErrInvalidTransaction. ExistingOnly requires a
// nonempty regular file or a valid directory manifest; invalid layouts return
// ErrInvalidStoreLayout with the underlying cause when available.
//
// With ExistingOnly false, a file is created exclusively; a directory follows
// its native open-or-create behavior. Callers must provide a private new
// directory when they require a new store. ReadOnly requires ExistingOnly.
// This function neither acquires application ownership nor proves store
// identity. The caller controls parent directories, retains its ownership lock
// through Close, and validates the opened identity before PKI operations.
// The caller owns the returned store. Errors never authorize replaying effects.
func OpenLocalKeyspace(driver, dir string, options LocalKeyspaceOptions) (database.AtomicStore, error) {
	if dir == "" || options.FileName == "." || len(options.FileName) > 255 ||
		!filepath.IsLocal(options.FileName) || strings.ContainsAny(options.FileName, "/\\:\x00") ||
		len(options.Table) == 0 || len(options.Table) > 255 || options.LockTimeout <= 0 ||
		options.ReadOnly && !options.ExistingOnly || options.BorrowedReadLock && !options.ReadOnly {
		return nil, database.ErrInvalidTransaction
	}
	name, err := CanonicalLocalDriver(driver)
	if err != nil {
		return nil, err
	}
	if name != BBoltDriver {
		return OpenFlatKeyspace(name, dir, database.FlatKeyspaceOptions{
			Table:            options.Table,
			ReadOnly:         options.ReadOnly,
			ExistingOnly:     options.ExistingOnly,
			BorrowedReadLock: options.BorrowedReadLock,
		})
	}
	path := filepath.Join(dir, options.FileName)
	if options.ExistingOnly {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, errors.Join(database.ErrInvalidStoreLayout, err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, database.ErrInvalidStoreLayout
		}
	}
	store, err := New(name, path, WithFileOptions(database.FileOptions{
		ReadOnly:     options.ReadOnly,
		ExistingOnly: options.ExistingOnly,
		LockTimeout:  options.LockTimeout,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if options.ExistingOnly {
				flags &^= os.O_CREATE
			} else {
				flags |= os.O_EXCL
			}
			return os.OpenFile(name, flags, mode)
		},
	}))
	if err != nil {
		return nil, err
	}
	atomic, ok := store.(database.AtomicStore)
	if !ok {
		return nil, errors.Join(database.ErrOpNotSupported, store.Close())
	}
	return atomic, nil
}
