// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"strings"

	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

// ReadPrivateSnapshot reads all tables from an existing, closed, disposable
// private copy. The caller must exclude every writer and control the copy's
// ancestors. This is not a live database inspection or a backup operation.
// Native opens may touch their internal files, so never pass the sealed
// original. Windows Badger lacks a shared reader lock: only that driver on
// Windows bypasses its native guard, relying on the copy's exclusive ownership.
// Limits are applied before retaining logical data. No partial result, repair,
// truncation, retries or fallback to a different driver are performed.
// Context cancellation cannot interrupt native open/close operations.
func ReadPrivateSnapshot(ctx context.Context, driver, path string, limits database.SnapshotLimits) (database.SnapshotRows, error) {
	if ctx == nil || path == "" || limits.Validate() != nil {
		return nil, database.ErrInvalidSnapshot
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch strings.ToLower(driver) {
	case BBoltDriver:
		return bolt.ReadPrivateSnapshot(ctx, path, limits)
	case BadgerDriver, BadgerV1Driver:
		return badgerV1.ReadPrivateSnapshot(ctx, path, limits)
	case BadgerV2Driver:
		return badgerV2.ReadPrivateSnapshot(ctx, path, limits)
	default:
		return nil, database.ErrOpNotSupported
	}
}
