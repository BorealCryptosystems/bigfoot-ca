// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import "context"

// ClockedUpdater explicitly enables time predicates in an atomic transaction.
// Shared stores use their server clock after acquiring the preceding comparison
// locks. Exclusive local stores use their writer's clock inside the transaction;
// choosing this capability explicitly accepts that local clock. No clock is
// supplied by the caller or substituted for an unavailable server clock.
// Existing shared UpdateContext implementations also support server-time
// predicates; local UpdateContext requires this explicit clock capability.
// Predicates are evaluated in the transaction before commit/fsync, not after
// commit acknowledgement. Successful commit validates the comparison read set;
// elapsed commit or delivery time is not a guarantee of validity at receipt.
//
// The caller exclusively owns a valid, non-nil batch until return. The existing
// Update contract, native transaction bounds and errors remain applicable.
// A failed predicate rolls back the batch. No automatic retry is added; a lost
// commit acknowledgement does not authorize replaying an external effect.
type ClockedUpdater interface {
	UpdateWithClock(*Tx) error
}

// ContextClockedUpdater combines explicit clock selection with ContextUpdater's
// cancellation and output ownership contract. Time is sampled inside the native
// transaction after preceding comparisons, never before waiting for a writer.
// Optimistic engines validate their read set on commit; callers requiring a
// decision even when values are unchanged must include a write in the batch.
// There is no retry and no fallback to a different clock or contextless update.
type ContextClockedUpdater interface {
	UpdateWithClockContext(context.Context, *Tx) error
}
