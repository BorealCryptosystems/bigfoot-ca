// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"context"
	"errors"
)

// ContextUpdater executes one atomic data transaction with the caller's context.
// It supports Get, Set, Delete, CmpAndSwap and CmpOrRollback; schema and clock
// commands are refused before execution. The caller exclusively owns tx and its
// byte slices until return. Failed transactions expose no provisional results.
// There is no automatic retry. A commit error can leave the durable outcome
// uncertain and is not permission to replay an external effect.
//
// Cancellation is checked before execution and before committing local changes.
// Native local lock acquisition and commit are not interruptible; cancellation
// racing a successful commit does not undo it or turn its success into failure.
// Shared stores propagate the context to native requests. Pinned ownership
// sessions instead check it between requests and before commit, so cancellation
// does not discard the owning connection. An in-flight native request is still
// bounded by the configured operation timeout; it can delay cancellation.
// Missing capability must be refused by consumers.
type ContextUpdater interface {
	UpdateContext(context.Context, *Tx) error
}

// PrepareContextUpdate clears stale outputs and validates a data-only batch.
// It performs no storage operation and does not take ownership of the batch.
func PrepareContextUpdate(ctx context.Context, tx *Tx) error {
	clearUpdateResults(tx)
	if ctx == nil || tx == nil || len(tx.Operations) == 0 {
		return ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, operation := range tx.Operations {
		if operation == nil {
			return ErrInvalidTransaction
		}
		switch operation.Cmd {
		case Get, Set, Delete, CmpAndSwap, CmpOrRollback:
		default:
			return ErrOpNotSupported
		}
	}
	return nil
}

// FinishContextUpdate preserves a failed transaction's native error and adds
// the context cause when cancellation was also observed. It never converts an
// observed successful commit into failure, nor a failed commit into success.
func FinishContextUpdate(ctx context.Context, tx *Tx, err error) error {
	if err == nil {
		return nil
	}
	clearUpdateResults(tx)
	if ctx != nil {
		if canceled := ctx.Err(); canceled != nil && !errors.Is(err, canceled) {
			return errors.Join(err, canceled)
		}
	}
	return err
}

func clearUpdateResults(tx *Tx) {
	if tx == nil {
		return
	}
	for _, operation := range tx.Operations {
		if operation != nil {
			operation.Result = nil
			operation.Swapped = false
		}
	}
}
