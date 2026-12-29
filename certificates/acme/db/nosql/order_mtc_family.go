// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
)

// BindMTCFamily attaches the authority's validated family before serving ACME.
// It borrows the same owner, opens nothing and may not replace an existing
// binding. Missing, foreign and shared-store families are refused.
func (db *DB) BindMTCFamily(ctx context.Context, family *ledger.NoSQLFamily) error {
	if db == nil || family == nil {
		return errors.New("ACME MTC family is unavailable")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	if db.sqlShared || db.mtcFamily != nil {
		return errors.New("ACME MTC family cannot be bound")
	}
	if err := family.CheckOwner(ctx, db.db); err != nil {
		return err
	}
	db.mtcFamily = family
	return nil
}

// Called under orderMu. The catalog comparison is committed with ownership,
// authorization, exact CSR, request ID and lifecycle replay consumption.
func (db *DB) compareMTCFamilyReservation(ctx context.Context, tx *database.Tx,
	binding acme.MTCOrderBinding,
) error {
	if db.mtcFamily != nil {
		return db.mtcFamily.CompareCurrent(ctx, db.db, tx, binding.Origin)
	}
	if db.sqlShared {
		// Shared-store family activation is refused until its transaction
		// capability is qualified. Existing single-log fencing still applies.
		return nil
	}
	return ledger.RequireNoLocalFamily(ctx, db.db)
}
