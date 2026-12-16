// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql"
)

type popAccountSnapshot struct {
	capacity      int
	generation    uint64
	accountSlots  []popAccountRef
	actualSlots   []popAccountRef
	globalCorrupt bool
}

// snapshotPoPAccount performs the global corruption scan without holding an
// ACME account or PoP lock. A generation change makes the result unusable;
// account deactivation then chooses the safe quarantine path.
func (db *DB) snapshotPoPAccount(ctx context.Context,
	accountID string,
) (*popAccountSnapshot, error) {
	if db == nil || ctx == nil || ctx.Err() != nil || accountID == "" {
		return nil, errors.New("invalid ACME PoP account snapshot")
	}
	stored, err := db.db.Get(popMetadataTable, []byte("slotCapacity"))
	if nosql.IsErrNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	value, ok := strings.CutPrefix(string(stored), "v2:")
	if !ok {
		value = string(stored)
	}
	capacity, err := strconv.Atoi(value)
	if err != nil || capacity <= 0 ||
		capacity > config.MaxPoPActiveOrders {
		return nil, errors.New("ACME PoP capacity metadata is corrupt")
	}
	g0, err := db.readPoPGeneration()
	if err != nil {
		return nil, err
	}
	snapshot := &popAccountSnapshot{
		capacity: capacity, generation: g0,
	}
	snapshot.accountSlots, err = db.readPoPAccountSlots(accountID, capacity)
	if err != nil {
		return nil, err
	}
	for slot := 0; slot < capacity; slot++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ref, err := db.readPoPSlot(slot)
		if nosql.IsErrNotFound(err) {
			continue
		}
		if err != nil || ref.Version != 1 || ref.OrderID == "" ||
			ref.ChallengeID == "" {
			snapshot.globalCorrupt = true
			continue
		}
		order, err := db.getDBOrder(ctx, ref.OrderID)
		if err != nil || order.PoP == nil || !order.PoP.Valid() {
			snapshot.globalCorrupt = true
			continue
		}
		if order.AccountID == accountID {
			snapshot.actualSlots = append(snapshot.actualSlots,
				popAccountRef{Slot: slot, OrderID: ref.OrderID,
					ChallengeID: ref.ChallengeID})
		}
	}
	g1, err := db.readPoPGeneration()
	if err != nil || g1 != g0 {
		return nil, errors.New("ACME PoP account snapshot changed during scan")
	}
	if !slices.IsSortedFunc(snapshot.actualSlots,
		func(a, b popAccountRef) int { return a.Slot - b.Slot }) {
		return nil, errors.New("ACME PoP account slots are unsorted")
	}
	return snapshot, nil
}
