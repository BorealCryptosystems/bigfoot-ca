// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"io"

	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
)

// CopyClosedFiles reads a frozen local store and optionally copies it into an
// absent target. Driver names must be canonical (bbolt, badgerv1, badgerv2).
// The caller must stop all writers and control both paths and their ancestors. This operation does not validate database identity or admit
// a restore. Files are sorted by name; each stream record is the uint64 big-endian
// name length, name bytes, uint64 content size and content bytes by default.
// ClosedFileSchemaV1 selects the separately documented versioned header.
// Copied files are synced before success. The stream can
// contain secrets: use a hash or protected destination, never a public log.
// With an empty target no copy is made. Source is never opened for writing.
// A failed stream must be discarded. Only a target created by this call is
// cleaned on failure; a cleanup failure is returned with the original error.
// Context cancellation is checked during reading; OS locks and closes are not
// interruptible. There is no retry, process coordination or provider fallback.
func CopyClosedFiles(ctx context.Context, driver, path, target string, limits database.ClosedFileLimits, stream io.Writer) error {
	switch driver {
	case BBoltDriver:
		return bolt.CopyClosedFiles(ctx, path, target, limits, stream)
	case BadgerV1Driver:
		return badgerV1.CopyClosedFiles(ctx, path, target, limits, stream)
	case BadgerV2Driver:
		return badgerV2.CopyClosedFiles(ctx, path, target, limits, stream)
	default:
		return database.ErrOpNotSupported
	}
}
