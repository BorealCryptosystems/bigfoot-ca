//go:build !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"database/sql"
	"errors"

	"github.com/smallstep/nosql/database"
)

// EnableExclusiveSQLAdmin uses the original pinned initializer connection.
// It cannot be combined with schema creation or replayed on this session.
func (init *emptyAuthorityInit) EnableExclusiveSQLAdmin(ctx context.Context, transition database.SQLAdminTransition) error {
	tx, err := transition.Transaction()
	if err != nil {
		return err
	}
	return init.withSession(ctx, func(op context.Context) error {
		if init.begin || init.published || init.initPrincipal == "" || init.servicePrincipal == "" {
			return errors.New("exclusive administration requires a fresh, excluded initializer")
		}
		init.tainted = true
		sqlTx, err := init.conn.BeginTx(op, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if err != nil {
			return err
		}
		if err := init.checkHeldOn(op, sqlTx); err != nil {
			return errors.Join(err, sqlTx.Rollback())
		}
		if err := verifyMySQLRuntimeExclusion(op, sqlTx, init.initPrincipal, init.servicePrincipal); err != nil {
			return errors.Join(err, sqlTx.Rollback())
		}
		var occupied bool
		if err := sqlTx.QueryRowContext(op,
			"SELECT EXISTS (SELECT 1 FROM acme_classic_finalization_owner)").Scan(&occupied); err != nil || occupied {
			return errors.Join(errors.New("classic SQL owner inventory is not empty or unavailable"), sqlTx.Rollback())
		}
		return init.db.updateOnSQLTx(op, tx, sqlTx)
	})
}
