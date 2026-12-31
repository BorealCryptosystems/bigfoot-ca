// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"bytes"
	"context"
)

// ContextInitializer creates one local table and compares/publishes its data
// in one atomic administrative transaction. It is distinct from ContextUpdater,
// whose data-only contract remains unchanged. Shared service handles must not
// implement this capability. Cancellation and outcome follow ContextUpdater;
// no transaction or external effect is retried.
type ContextInitializer interface {
	InitializeContext(context.Context, *Tx) error
}

// PrepareContextInitialization validates one CreateTable followed by comparisons
// and sets on that table. Comparisons must precede writes. The caller owns tx
// and bounds its key/value material; no schema deletion or clock is accepted.
func PrepareContextInitialization(ctx context.Context, tx *Tx) error {
	return prepareInitialization(ctx, tx, false)
}

// ContextClockedInitializer is a local-only capability. The time predicate
// must run after all comparisons and before writes in the same transaction.
type ContextClockedInitializer interface {
	InitializeWithClockContext(context.Context, *Tx) error
}

func PrepareClockedInitialization(ctx context.Context, tx *Tx) error {
	return prepareInitialization(ctx, tx, true)
}

func prepareInitialization(ctx context.Context, tx *Tx, clock bool) error {
	clearUpdateResults(tx)
	if ctx == nil || tx == nil || len(tx.Operations) < 3 || tx.Operations[0] == nil {
		return ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	first := tx.Operations[0]
	if first.Cmd != CreateTable || ValidateBoundedGet(first.Bucket, 1) != nil {
		return ErrOpNotSupported
	}
	compared, written, checked := false, false, false
	for _, operation := range tx.Operations[1:] {
		if clock && operation != nil && operation.Cmd == ServerTimeWindow {
			if checked || written || !compared || len(operation.Bucket) != 0 || len(operation.Key) != 0 || len(operation.Value) != 0 || len(operation.CmpValue) != 0 || operation.TimeStart.IsZero() || !operation.TimeStart.Before(operation.TimeBoundary) || operation.MaxClockSkew <= 0 {
				return ErrInvalidTransaction
			}
			checked = true
			continue
		}
		if operation == nil || !bytes.Equal(first.Bucket, operation.Bucket) || len(operation.Key) == 0 {
			return ErrInvalidTransaction
		}
		switch operation.Cmd {
		case CmpOrRollback:
			if written || checked {
				return ErrInvalidTransaction
			}
			compared = true
		case Set:
			if !compared || clock && !checked {
				return ErrInvalidTransaction
			}
			written = true
		default:
			return ErrOpNotSupported
		}
	}
	if !written {
		return ErrInvalidTransaction
	}
	return nil
}
