// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

// ContextReader preserves the legacy Get contract with caller cancellation.
// The caller owns returned bytes. Missing records keep the driver's absence
// error, unless cancellation also occurred. A failed or canceled observation
// returns no value and preserves its causes. This reads the complete value;
// consumers requiring a pre-copy bound must use ContextBoundedReader instead.
// Local native lock acquisition and copies cannot be interrupted. Shared
// drivers use the existing pool and configured operation timeout. No retry,
// mutation, write transaction or new connection pool is performed.
type ContextReader interface {
	GetContext(context.Context, []byte, []byte) ([]byte, error)
}

// ValidateContextGet rejects missing or canceled contexts before storage.
func ValidateContextGet(ctx context.Context) error {
	if ctx == nil {
		return errors.New("read context is required")
	}
	return ctx.Err()
}

// ReadContext requires the contextual reader without a context-free fallback.
func ReadContext(ctx context.Context, store DB, bucket, key []byte) ([]byte, error) {
	if err := ValidateContextGet(ctx); err != nil {
		return nil, err
	}
	reader, ok := store.(ContextReader)
	if !ok {
		return nil, ErrOpNotSupported
	}
	value, err := reader.GetContext(ctx, bucket, key)
	return FinishContextRead(ctx, value, err)
}
