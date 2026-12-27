//go:build !nobbolt

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package bolt

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/closedcopy"
	"github.com/smallstep/nosql/internal/snapshot"
	native "go.etcd.io/bbolt"
)

func ReadPrivateSnapshot(ctx context.Context, path string, limits database.SnapshotLimits) (rows database.SnapshotRows, result error) {
	collector, err := snapshot.New(ctx, limits)
	if err != nil {
		return nil, err
	}
	opened, err := native.Open(path, 0600, &native.Options{
		ReadOnly: true,
		OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
			return os.OpenFile(name, flags&^os.O_CREATE, mode)
		},
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, opened.Close())
		if result != nil {
			rows = nil
		}
	}()
	err = opened.View(func(tx *native.Tx) error {
		return tx.ForEach(func(name []byte, bucket *native.Bucket) error {
			if err := collector.Append(name, nil, nil); err != nil {
				return err
			}
			return bucket.ForEach(func(key, value []byte) error {
				if value == nil || len(key) == 0 {
					return database.ErrInvalidSnapshot
				}
				return collector.Append(name, key, value)
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return collector.Finish()
}

// CopyClosedFiles implements the closed physical inventory for this driver.
func CopyClosedFiles(ctx context.Context, path, target string, limits database.ClosedFileLimits, stream io.Writer) error {
	return closedcopy.Run(ctx, path, target, limits, stream, closedcopy.Layout{})
}
