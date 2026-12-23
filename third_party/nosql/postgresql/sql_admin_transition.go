//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package postgresql

import (
	"context"
	"database/sql"
	"errors"

	"github.com/smallstep/nosql/database"
)

// EnableExclusiveSQLAdmin never borrows a pooled connection for publication.
// The initialization advisory lock and principal exclusion are verified on
// the transaction that changes the exact role and compares the idle barrier.
func (s *emptyAuthorityInit) EnableExclusiveSQLAdmin(ctx context.Context, transition database.SQLAdminTransition) error {
	tx, err := transition.Transaction()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tx != nil || s.closed || s.failed || !s.excluded || s.markerTable != nil {
		return errors.New("exclusive administration requires a fresh, excluded initializer")
	}
	bounded, cancel, err := emptyInitContext(ctx, s.db.operationTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	s.failed = true
	sqlTx, err := s.conn.BeginTx(bounded, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	s.tx = sqlTx
	defer func() { s.tx = nil }()
	if err := s.health(bounded); err != nil {
		return errors.Join(err, sqlTx.Rollback())
	}
	if err := s.verifyRuntimeExclusion(bounded, s.initPrincipal, s.servicePrincipal); err != nil {
		return errors.Join(err, sqlTx.Rollback())
	}
	var occupied bool
	if err := sqlTx.QueryRowContext(bounded,
		"SELECT EXISTS (SELECT 1 FROM acme_classic_finalization_owner)").Scan(&occupied); err != nil || occupied {
		return errors.Join(errors.New("classic SQL owner inventory is not empty or unavailable"), sqlTx.Rollback())
	}
	result, _ := s.db.updateOnSQLTx(bounded, tx, sqlTx)
	return result
}
