// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

// ContextBoundedReader reads a single value without copying an oversized value
// into the caller. The caller owns the returned bytes. Missing keys return
// ErrNotFound; an absent capability must be refused, not silently bypassed.
// Cancellation discards the read result and preserves both the context and
// native error causes. It is never evidence that the key is absent.
// Local native lock acquisition and reads cannot be interrupted: cancellation
// is checked before and after them. Shared drivers use the caller context and
// their configured deadline on the existing connection pool, not an owner's
// reserved session. No retry, write or new pool is performed.
type ContextBoundedReader interface {
	GetBoundedContext(context.Context, []byte, []byte, int) ([]byte, error)
}

// ValidateContextBoundedGet rejects invalid or cancelled reads before storage.
func ValidateContextBoundedGet(ctx context.Context, key []byte, maxValueBytes int) error {
	if ctx == nil {
		return errors.New("bounded read context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ValidateBoundedGet(key, maxValueBytes)
}

// FinishContextRead preserves read diagnostics and never exposes partial data
// after a failure or observed cancellation. Unlike a write, a successful read
// has no durable effect whose result would have to survive cancellation.
func FinishContextRead(ctx context.Context, value []byte, err error) ([]byte, error) {
	if ctx == nil {
		return nil, errors.Join(err, errors.New("bounded read context is required"))
	}
	if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
		err = errors.Join(err, canceled)
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}
