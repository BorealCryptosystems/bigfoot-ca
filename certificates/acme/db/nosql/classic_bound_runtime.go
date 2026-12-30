// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql/database"
)

// BoundFinalizationV3Active selects the existing one-use intent protocol for
// an order attributed to the issuer registry. SQL keeps its normal finalizer
// registration and maintenance barrier; fixed-issuer SQL selection is unchanged.
func (db *DB) BoundFinalizationV3Active() (bool, error) {
	if db == nil || db.db == nil {
		return false, nil
	}
	if !db.sqlShared {
		return db.ClassicLocalV3Active()
	}
	if _, err := db.ClassicSQLRuntimeOwner(); err != nil {
		return false, err
	}
	state, _, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" || state.OwnerCount == 0 {
		return false, errors.New("bound finalization blocked by SQL maintenance")
	}
	return db.orderV3Active()
}

// updateClassicJournal preserves the current finalizer's SQL capability in
// the same atomic batch as the order mutation. Comparisons do not retain a
// global lock during signing. An unbound SQL intent must use its existing,
// distinct fixed-issuer protocol and cannot enter this journal format.
func (db *DB) updateClassicJournal(ctx context.Context, tx *database.Tx, assignment *registry.Assignment) error {
	if ctx == nil || tx == nil {
		return database.ErrInvalidTransaction
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if db.sqlShared {
		if assignment == nil || !assignment.Valid() {
			return errors.New("shared journal requires an issuer assignment")
		}
		owner, err := db.ClassicSQLRuntimeOwner()
		if err != nil {
			return err
		}
		state, raw, err := db.readClassicSQLState()
		if err != nil || state.Mode != "normal" || state.OwnerCount == 0 {
			return errors.New("bound finalization blocked by SQL maintenance")
		}
		_, ownerRaw, err := db.checkedClassicSQLOwner(owner)
		if err != nil {
			return err
		}
		tx.Cmp(classicFinalizationBarrierTable, classicFinalizationBarrierKey, raw)
		tx.Cmp(classicFinalizationOwnerTable, []byte(owner.ID), ownerRaw)
	}
	return db.db.Update(tx)
}
