// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "context"

// EmptyAuthorityInit initializes one pre-provisioned, empty SQL authority
// schema on a single pinned server session. The implementation must not
// substitute a pooled connection after session loss. The initialization
// principal and runtime principal must be distinct, and the runtime principal
// must be excluded before the first schema mutation.
// TargetIdentity is stable across ordinary sessions of the same target. A
// caller compares its digest with an explicit operator expectation before
// BeginEmptySchema.
//
// BeginEmptySchema establishes the pending marker before other DDL. PostgreSQL
// may keep that marker and subsequent DDL in one uncommitted transaction;
// MySQL must persist it because its DDL commits implicitly. Update publishes
// the final role and schema marker only after VerifyExpectedTables succeeds.
// Close aborts an uncommitted PostgreSQL initialization and releases the
// session lock. A partial MySQL initialization remains visibly pending and
// requires explicit offline repair rather than an automatic retry.
// VerifyExpectedTables takes only application tables. It additionally
// requires the pending marker table to contain exactly the supplied marker
// and rejects every unexpected schema object or application row.
type EmptyAuthorityInit interface {
	TargetIdentity(context.Context) ([]byte, error)
	VerifyRuntimeExclusion(context.Context, string, string) error
	HasAnyTable(context.Context) (bool, error)
	BeginEmptySchema(context.Context, []byte, []byte, []byte) error
	CreateTable(context.Context, []byte) error
	EnsureValueCapacity(context.Context, []byte, int) error
	PrepareSLHProofIndex(context.Context) error
	VerifyExpectedTables(context.Context, [][]byte, []byte, []byte, []byte) error
	Health(context.Context) error
	Update(context.Context, *Tx) error
	GetBounded(context.Context, []byte, []byte, int) ([]byte, error)
	Close() error
}
