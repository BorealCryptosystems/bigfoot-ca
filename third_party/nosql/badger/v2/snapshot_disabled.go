//go:build nobadger || nobadgerv2

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"
	"github.com/smallstep/nosql/database"
	"io"
)

func ReadPrivateSnapshot(context.Context, string, database.SnapshotLimits) (database.SnapshotRows, error) {
	return nil, database.ErrOpNotSupported
}

func CopyClosedFiles(context.Context, string, string, database.ClosedFileLimits, io.Writer) error {
	return database.ErrOpNotSupported
}
