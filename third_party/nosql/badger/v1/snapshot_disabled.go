//go:build nobadger || nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"
	"github.com/smallstep/nosql/database"
)

func ReadPrivateSnapshot(context.Context, string, database.SnapshotLimits) (database.SnapshotRows, error) {
	return nil, database.ErrOpNotSupported
}
