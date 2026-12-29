//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"

	"github.com/smallstep/nosql/database"
)

var _ database.ContextUpdater = (*DB)(nil)

// UpdateContext executes one data transaction without replaying a failed batch.
func (db *DB) UpdateContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	if db == nil || db.db == nil {
		return database.ErrTransactionClosed
	}
	query, cancel, err := db.recordContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	defer func() { err = database.FinishContextUpdate(query, tx, err) }()
	return db.updateOnce(query, tx)
}

// UpdateWithClockContext uses the native server clock and preserves the
// existing transaction, cancellation and session ownership checks.
func (db *DB) UpdateWithClockContext(ctx context.Context, tx *database.Tx) error {
	return db.UpdateContext(ctx, tx)
}

var _ database.ContextClockedUpdater = (*DB)(nil)
