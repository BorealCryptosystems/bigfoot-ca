// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/smallstep/nosql/database"
)

// updateContext preserves the owning store and refuses missing capabilities.
// It never retries an uncertain write or converts a known commit into failure.
func (db *DB) updateContext(ctx context.Context, tx *database.Tx) error {
	if err := database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	if db == nil || db.db == nil {
		return database.ErrTransactionClosed
	}
	updater, ok := db.db.(database.ContextUpdater)
	if !ok {
		return database.ErrOpNotSupported
	}
	err := updater.UpdateContext(ctx, tx)
	return database.FinishContextUpdate(ctx, tx, err)
}
