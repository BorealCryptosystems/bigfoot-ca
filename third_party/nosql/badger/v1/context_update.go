//go:build !nobadger && !nobadgerv1

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package badger

import (
	"context"

	"github.com/smallstep/nosql/database"
)

// All four entry points call updateContextClock. Its beginOperation guard
// rejects nil or closed handles under the same lifetime lock held throughout
// the write. A preliminary unlocked check of db.db would race Close.
var _ database.ContextUpdater = (*DB)(nil)

// InitializeContext is an explicit atomic local schema-and-data operation.
func (db *DB) InitializeContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextInitialization(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	return db.updateContext(ctx, tx)
}

// UpdateContext executes one data transaction without replaying a failed batch.
func (db *DB) UpdateContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdate(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	return db.updateContext(ctx, tx)
}

// UpdateWithClockContext explicitly selects the local writer clock within the
// native transaction. A failed predicate or cancellation rolls back the batch.
func (db *DB) UpdateWithClockContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	return db.updateContextClock(ctx, tx, true)
}

var _ database.ContextClockedUpdater = (*DB)(nil)

// InitializeWithClockContext enforces the clock predicate in the native writer.
func (db *DB) InitializeWithClockContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareClockedInitialization(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	return db.updateContextClock(ctx, tx, true)
}
