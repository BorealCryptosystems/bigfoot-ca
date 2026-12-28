// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

// ContextLister preserves the legacy full-list contract with caller
// cancellation. Ordering and bucket ownership remain driver-specific, as for
// List; returned keys and values belong to the caller. No partial result is
// returned after a failure or observed cancellation, and both causes survive.
// This operation retains the full table in memory. Callers requiring a bounded
// page must use ContextPager instead. Local native lock acquisition and value
// copies cannot be interrupted; the context is checked between records and on
// completion. Shared drivers use the caller context and configured deadline
// on the existing pool. No retry, mutation or new pool is performed.
type ContextLister interface {
	ListContext(context.Context, []byte) ([]*Entry, error)
}

// ValidateContextList rejects missing or canceled contexts before storage.
func ValidateContextList(ctx context.Context) error {
	if ctx == nil {
		return errors.New("list context is required")
	}
	return ctx.Err()
}

// FinishContextList preserves storage and cancellation causes and discards a
// partial observation. A completed list has no durable effect to preserve.
func FinishContextList(ctx context.Context, entries []*Entry, err error) ([]*Entry, error) {
	if _, err := FinishContextRead(ctx, nil, err); err != nil {
		return nil, err
	}
	return entries, nil
}

// ReadListContext requires the contextual capability; it never substitutes a
// context-free list when the owning store does not support it.
func ReadListContext(ctx context.Context, store DB, bucket []byte) ([]*Entry, error) {
	if err := ValidateContextList(ctx); err != nil {
		return nil, err
	}
	lister, ok := store.(ContextLister)
	if !ok {
		return nil, ErrOpNotSupported
	}
	entries, err := lister.ListContext(ctx, bucket)
	return FinishContextList(ctx, entries, err)
}
