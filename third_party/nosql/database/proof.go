// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "context"

// ProofRecords is an optional capability of an already open authority store.
// No operation accepts SQL or connection parameters. A successful write wins
// once. An uncertain write must not be retried by the adapter. VisitProofPaths
// calls visit synchronously in key order and stops at its first error. The
// caller enforces the aggregate byte budget while the driver limits each row.
type ProofRecords interface {
	InsertProofReplay(ctx context.Context, key [32]byte, value []byte) (bool, error)
	InsertProofHandle(ctx context.Context, key [32]byte, value []byte) (bool, error)
	ConsumeProofHandle(ctx context.Context, key [32]byte, expected, marker []byte) (bool, error)
	ReadProofHandle(ctx context.Context, key [32]byte, limit int64) ([]byte, error)
	ReadProofLeaf(ctx context.Context, key [32]byte, limit int64) ([]byte, error)
	VisitProofPaths(ctx context.Context, key [32]byte, limit, rows int64, visit func([]byte, []byte) error) error
}
