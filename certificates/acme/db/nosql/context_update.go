// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/smallstep/nosql/database"
)

// updateContext keeps the owning authority wrapper in the call path. It never
// unwraps a store or silently substitutes an operation that ignores cancellation.
func (db *DB) updateContext(ctx context.Context, tx *database.Tx) error {
	if err := database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	if db == nil || db.db == nil {
		return database.ErrTransactionClosed
	}
	updater, ok := db.db.(database.ContextUpdater)
	if !ok {
		return database.ErrOpNotSupported
	}
	return updater.UpdateContext(ctx, tx)
}
