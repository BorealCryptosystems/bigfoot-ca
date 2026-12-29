//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

// UpdateContext uses the existing pinned session and its ownership check.
// It does not acquire another lease, reconnect, or retry the transaction.
func (lease *authorityLease) UpdateContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	if lease == nil || lease.db == nil || lease.conn == nil {
		return database.ErrTransactionClosed
	}
	// As with the native local writer lock, this existing mutex is not
	// interruptible. Check cancellation again before touching the session.
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease.closed {
		return database.ErrTransactionClosed
	}
	// Cancelling a native request can close its physical connection. Keep
	// the owner's existing bounded session alive, then roll back if the
	// request was cancelled before commit. No query or batch is replayed.
	query, cancel := lease.db.operationContext()
	defer cancel()
	defer func() {
		err = database.FinishContextUpdate(ctx, tx,
			database.FinishContextUpdate(query, tx, err))
	}()
	native, err := lease.conn.BeginTx(query, nil)
	if err != nil {
		return err
	}
	if err := lease.checkHeld(query, native); err != nil {
		return errors.Join(err, native.Rollback())
	}
	var rejected bool
	err, rejected = lease.db.updateOnSQLTxWithCancellation(query, ctx, tx, native)
	if rejected {
		return errors.Join(database.ErrTransactionConflict, err)
	}
	return err
}

// UpdateWithClockContext uses the native server clock and preserves the
// existing transaction, cancellation and session ownership checks.
func (lease *authorityLease) UpdateWithClockContext(ctx context.Context, tx *database.Tx) error {
	return lease.UpdateContext(ctx, tx)
}

var _ database.ContextClockedUpdater = (*authorityLease)(nil)
