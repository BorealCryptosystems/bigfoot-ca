// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "context"

// releaseInvalidReplacement frees a predecessor only after the order is
// durable and invalid. A failure is surfaced so a later read can retry.
func releaseInvalidReplacement(ctx context.Context, db DB, order *Order) error {
	if order == nil || order.Status != StatusInvalid || order.Replaces == "" {
		return nil
	}
	store, ok := db.(ReplacementOrderStore)
	if !ok {
		return NewErrorISE("replacement order storage is unavailable")
	}
	if err := store.ReleaseOrderReplacement(ctx, order.ID); err != nil {
		return WrapErrorISE(err, "error releasing invalid replacement")
	}
	return nil
}
