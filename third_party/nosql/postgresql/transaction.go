//go:build !nopgx

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/sqlatomic"
)

var _ database.TransactionalDB = (*DB)(nil)

func transactionAborted(err error) bool {
	var cause *pgconn.PgError
	return errors.As(err, &cause) && (cause.Code == "40001" || cause.Code == "40P01")
}

func (db *DB) View(ctx context.Context, l database.TransactionLimits, f func(database.ReadTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	dialect := sqlatomic.Dialect{
		PostgreSQL: true, Quote: quoteIdentifier, Aborted: transactionAborted,
		ClosedConnection: pgconn.ErrConnClosed,
	}
	return sqlatomic.Run(ctx, db.db, dialect, db.operationTimeout, l, false, func(t *sqlatomic.Transaction) error { return f(t) })
}
func (db *DB) Modify(ctx context.Context, l database.TransactionLimits, f func(database.WriteTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	return sqlatomic.Run(ctx, db.db, sqlatomic.Dialect{PostgreSQL: true, Quote: quoteIdentifier, Aborted: transactionAborted}, db.operationTimeout, l, true, func(t *sqlatomic.Transaction) error { return f(t) })
}
