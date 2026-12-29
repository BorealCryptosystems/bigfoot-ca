// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// InitializeContext forwards an explicitly requested local bootstrap. It does
// not grant DDL to shared runtime handles or bypass a pinned mutation session.
func (db *DB) InitializeContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextInitialization(ctx, tx); err != nil {
		return err
	}
	if db == nil || db.DB == nil {
		return database.ErrTransactionClosed
	}
	scope, err := nosql.HandleTransactionScope(db.DB)
	if err != nil {
		return err
	}
	if scope != database.ExclusiveFileTransactions || db.mutationFence() != nil || db.adminBlocked.Load() {
		return database.ErrOpNotSupported
	}
	initializer, ok := db.DB.(database.ContextInitializer)
	if !ok {
		return database.ErrOpNotSupported
	}
	return initializer.InitializeContext(ctx, tx)
}

// UpdateContext preserves the authority's existing mutation checks while
// forwarding a data transaction, including supported time predicates, to the
// owning store or pinned session.
// Missing context support is refused; no unfenced or contextless fallback.
func (db *DB) UpdateContext(ctx context.Context, tx *database.Tx) (err error) {
	if err = database.PrepareContextUpdateWithTime(ctx, tx); err != nil {
		return err
	}
	defer func() { err = database.FinishContextUpdate(ctx, tx, err) }()
	if db == nil || db.DB == nil {
		return database.ErrTransactionClosed
	}
	fence := db.mutationFence()
	if fence == nil {
		updater, ok := db.DB.(database.ContextUpdater)
		if !ok {
			return database.ErrOpNotSupported
		}
		return updater.UpdateContext(ctx, tx)
	}
	if db.adminBlocked.Load() {
		return errors.New("exclusive SQL administration session blocked")
	}
	updater, ok := fence.lease.(database.ContextUpdater)
	if !ok {
		return database.ErrOpNotSupported
	}
	fenced := new(database.Tx)
	fenced.Cmp(fence.bucket, fence.key, fence.expected)
	fenced.Operations = append(fenced.Operations, tx.Operations...)
	return updater.UpdateContext(ctx, fenced)
}
