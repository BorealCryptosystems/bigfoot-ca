// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// deactivatePoPAccount makes the account status authoritative before inspecting
// any PoP index. The caller holds accountMu; the signing claim takes the same
// lock locally and compares this account row in its SQL transaction. Existing
// slots are reconciled synchronously. The inactive row also fences further
// use if a crash or corrupt index interrupts cleanup before the next sweep.
func (db *DB) deactivatePoPAccount(old, next *dbAccount) error {
	if db == nil || old == nil || next == nil ||
		old.ID != next.ID || old.Status != acme.StatusValid ||
		next.Status != acme.StatusDeactivated {
		return errors.New("invalid ACME PoP account deactivation")
	}
	previous, err := json.Marshal(old)
	if err != nil || len(previous) > maxClassicSQLAccountRecordBytes {
		return acme.NewErrorISE("stored account exceeds size limit")
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > maxClassicSQLAccountRecordBytes {
		return acme.NewErrorISE("account exceeds stored size limit")
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(old.ID), previous)
	tx.Set(accountTable, []byte(old.ID), encoded)
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.updatePoPAtomicNoGeneration(tx); err != nil {
		return err
	}
	if db.popCapacity > 0 {
		if err := db.reconcileDeactivatedAccount(old.ID); err != nil {
			// Deactivation has committed. Never undo it or touch an unverified
			// slot. Require reconciliation before allowing any new PoP order.
			db.popReady = false
		}
	}
	return nil
}

func (db *DB) reconcileDeactivatedAccount(accountID string) error {
	refs, err := db.readPoPAccountSlots(accountID, db.popCapacity)
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, ref := range refs {
		if err := db.capturePoPSQLGeneration(); err != nil {
			return err
		}
		err := db.reconcileDeactivatedSlot(ctx, accountID, ref)
		db.clearPoPSQLGeneration()
		if err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) reconcileDeactivatedSlot(ctx context.Context, accountID string, ref popAccountRef) error {
	active, err := db.readPoPSlot(ref.Slot)
	if err != nil || active.OrderID != ref.OrderID || active.ChallengeID != ref.ChallengeID {
		return errors.New("PoP deactivation slot changed")
	}
	order, err := db.getPoPDBOrder(ctx, ref.OrderID)
	if err != nil || order.AccountID != accountID {
		return errors.New("PoP deactivation account mismatch")
	}
	return db.reconcilePoPSlot(ctx, ref.Slot, clock.Now(), false)
}
