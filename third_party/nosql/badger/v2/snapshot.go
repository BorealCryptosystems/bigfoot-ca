//go:build !nobadger && !nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"

	native "github.com/dgraph-io/badger/v2"
	"github.com/dgraph-io/badger/v2/options"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/badgerlayout"
	"github.com/smallstep/nosql/internal/closedcopy"
	"github.com/smallstep/nosql/internal/snapshot"
)

func ReadPrivateSnapshot(ctx context.Context, path string, limits database.SnapshotLimits) (rows database.SnapshotRows, result error) {
	collector, err := snapshot.New(ctx, limits)
	if err != nil {
		return nil, err
	}
	if err := badgerlayout.Check(path, func(file *os.File) ([]uint64, int64, error) {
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
	opts := native.DefaultOptions(path).WithReadOnly(true).
		WithBypassLockGuard(runtime.GOOS == "windows").WithLogger(nil).WithTruncate(false).
		WithTableLoadingMode(options.FileIO).WithValueLogLoadingMode(options.FileIO)
	opened, err := native.Open(opts)
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, opened.Close())
		if result != nil {
			rows = nil
		}
	}()
	err = opened.View(func(tx *native.Txn) error {
		options := native.DefaultIteratorOptions
		options.PrefetchValues = false
		iterator := tx.NewIterator(options)
		defer iterator.Close()
		for iterator.Rewind(); iterator.Valid(); iterator.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			item := iterator.Item()
			if item.ExpiresAt() != 0 || item.ValueSize() > int64(collector.Budget()) {
				return database.ErrInvalidSnapshot
			}
			if err := item.Value(func(value []byte) error {
				return collector.Badger(item.Key(), value)
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return collector.Finish()
}

// CopyClosedFiles implements the closed physical inventory for this driver.
func CopyClosedFiles(ctx context.Context, path, target string, limits database.ClosedFileLimits, stream io.Writer) error {
	return closedcopy.Run(ctx, path, target, limits, stream, closedcopy.Layout{Directory: true, KeyRegistry: true})
}
