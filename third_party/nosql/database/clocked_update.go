// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

// ClockedUpdater explicitly enables time predicates in an atomic transaction.
// Shared stores use their server clock after acquiring the preceding comparison
// locks. Exclusive local stores use their writer's clock inside the transaction;
// choosing this capability explicitly accepts that local clock. No clock is
// supplied by the caller or substituted for an unavailable server clock.
//
// The caller exclusively owns a valid, non-nil batch until return. The existing
// Update contract, native transaction bounds and errors remain applicable.
// A failed predicate rolls back the batch. No automatic retry is added; a lost
// commit acknowledgement does not authorize replaying an external effect.
type ClockedUpdater interface {
	UpdateWithClock(*Tx) error
}
