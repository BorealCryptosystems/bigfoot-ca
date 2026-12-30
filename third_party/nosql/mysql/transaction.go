//go:build !nomysql

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"errors"

	driver "github.com/go-sql-driver/mysql"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/internal/sqlatomic"
)

var _ database.TransactionalDB = (*DB)(nil)

func transactionAborted(err error) bool {
	var cause *driver.MySQLError
	// A lock wait timeout (1205) can roll back only the statement. It must
	// not acquire this whole-transaction guarantee.
	return errors.As(err, &cause) && cause.Number == 1213
}

func (db *DB) View(ctx context.Context, l database.TransactionLimits, f func(database.ReadTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	return sqlatomic.Run(ctx, db.db, sqlatomic.Dialect{PostgreSQL: false, Quote: quoteIdentifier, Aborted: transactionAborted}, db.operationTimeout, l, false, func(t *sqlatomic.Transaction) error { return f(t) })
}
func (db *DB) Modify(ctx context.Context, l database.TransactionLimits, f func(database.WriteTransaction) error) error {
	if db == nil || f == nil {
		return database.ErrInvalidTransaction
	}
	return sqlatomic.Run(ctx, db.db, sqlatomic.Dialect{PostgreSQL: false, Quote: quoteIdentifier, Aborted: transactionAborted}, db.operationTimeout, l, true, func(t *sqlatomic.Transaction) error { return f(t) })
}
