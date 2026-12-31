//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync/atomic"

	native "github.com/dgraph-io/badger/v2"
	"github.com/dgraph-io/badger/v2/options"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/badgerlayout"
)

type flatStore struct {
	native   *native.DB
	table    []byte
	readOnly bool
	closed   atomic.Bool
}

// OpenFlatKeyspace preserves the raw key format of a single-table store.
// ExistingOnly checks the physical layout before the native open; identity
// and the external ownership lock remain the caller's responsibility.
func OpenFlatKeyspace(dir string, settings database.FlatKeyspaceOptions) (database.AtomicStore, error) {
	if dir == "" || settings.Validate() != nil {
		return nil, database.ErrInvalidTransaction
	}
	if settings.ExistingOnly {
		if err := badgerlayout.Check(dir, func(file *os.File) ([]uint64, int64, error) {
			manifest, end, err := native.ReplayManifestFile(file)
			if err != nil {
				return nil, end, err
			}
			ids := make([]uint64, 0, len(manifest.Tables))
			for id := range manifest.Tables {
				ids = append(ids, uint64(id))
			}
			return ids, end, nil
		}); err != nil {
			return nil, err
		}
	}
	opts := native.DefaultOptions(dir).WithSyncWrites(true).WithTruncate(false).WithLogger(nil).
		WithReadOnly(settings.ReadOnly).
		WithBypassLockGuard(settings.BorrowedReadLock && runtime.GOOS == "windows").
		WithTableLoadingMode(options.FileIO).WithValueLogLoadingMode(options.FileIO)
	opened, err := native.Open(opts)
	if err != nil {
		// These driver versions flatten the cause into errFile's text. Match
		// only the specific replay diagnostic, never an arbitrary open error.
		if settings.ReadOnly && (errors.Is(err, native.ErrReplayNeeded) ||
			strings.HasSuffix(err.Error(), ". Error="+native.ErrReplayNeeded.Error())) {
			return nil, errors.Join(database.ErrJournalReplayRequired, err)
		}
		return nil, err
	}
	return &flatStore{
		native:   opened,
		table:    bytes.Clone(settings.Table),
		readOnly: settings.ReadOnly,
	}, nil
}

func (store *flatStore) Close() error {
	if store == nil || store.native == nil || !store.closed.CompareAndSwap(false, true) {
		return database.ErrTransactionClosed
	}
	return store.native.Close()
}
