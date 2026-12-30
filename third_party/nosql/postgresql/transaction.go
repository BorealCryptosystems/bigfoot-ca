//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/sqlatomic"
)

var _ database.TransactionalDB = (*DB)(nil)

func (db *DB) View(ctx context.Context, l database.TransactionLimits, f func(database.ReadTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	return sqlatomic.Run(ctx, db.db, sqlatomic.Dialect{PostgreSQL: true, Quote: quoteIdentifier}, db.operationTimeout, l, false, func(t *sqlatomic.Transaction) error { return f(t) })
}
func (db *DB) Modify(ctx context.Context, l database.TransactionLimits, f func(database.WriteTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	return sqlatomic.Run(ctx, db.db, sqlatomic.Dialect{PostgreSQL: true, Quote: quoteIdentifier}, db.operationTimeout, l, true, func(t *sqlatomic.Transaction) error { return f(t) })
}
