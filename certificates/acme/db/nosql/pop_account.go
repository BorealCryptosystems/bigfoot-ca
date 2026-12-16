// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strconv"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// deactivatePoPAccount is called while accountMu is held. It consumes every
// active proof and invalidates linked orders in the same account transaction,
// even if periodic upkeep has stopped. Corrupt links close PoP without
// preventing durable account deactivation.
func (db *DB) deactivatePoPAccount(ctx context.Context,
	old, next *dbAccount, snapshot *popAccountSnapshot,
	snapshotErr error,
) error {
	if db == nil || old == nil || next == nil ||
		old.ID != next.ID || next.Status != acme.StatusDeactivated {
		return errors.New("invalid ACME PoP account deactivation")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if db.sqlShared {
		if _, err := db.db.Get(popMetadataTable,
			[]byte(popSQLPoisonKey)); !nosql.IsErrNotFound(err) {
			return db.deactivatePoPAccountQuarantined(old, next,
				"PoP SQL state is already quarantined")
		}
	}
	if snapshotErr != nil || snapshot == nil {
		return db.deactivatePoPAccountQuarantined(old, next,
			"PoP account snapshot is unavailable")
	}
	generation, err := db.readPoPGeneration()
	if err != nil || generation != snapshot.generation ||
		db.popCapacity > 0 && db.popCapacity != snapshot.capacity {
		return db.deactivatePoPAccountQuarantined(old, next,
			"PoP account snapshot changed before deactivation")
	}
	if db.sqlShared {
		db.popSQLObservedGeneration = []byte(strconv.FormatUint(
			snapshot.generation, 10))
		defer db.clearPoPSQLGeneration()
	}
	accountSlots, err := db.readPoPAccountSlots(old.ID, snapshot.capacity)
	if err != nil || db.popAccountCapacity > 0 &&
		len(accountSlots) > db.popAccountCapacity ||
		!slices.Equal(accountSlots, snapshot.accountSlots) {
		return db.deactivatePoPAccountQuarantined(old, next,
			"account index is unreadable or exceeds qualified capacity")
	}
	actualSlots := snapshot.actualSlots
	globalCorrupt := snapshot.globalCorrupt
	tx := new(database.Tx)
	if db.sqlShared {
		prior, err := json.Marshal(old)
		if err != nil {
			return err
		}
		tx.Cmp(accountTable, []byte(old.ID), prior)
	}
	if !slices.IsSortedFunc(actualSlots, func(a, b popAccountRef) int {
		return a.Slot - b.Slot
	}) {
		return db.deactivatePoPAccountQuarantined(old, next,
			"global account slots are unsorted")
	}
	for _, actual := range actualSlots {
		if !slices.Contains(accountSlots, actual) {
			return db.deactivatePoPAccountQuarantined(old, next,
				"account index omits an active proof")
		}
	}
	if globalCorrupt && accountSlots == nil {
		return db.deactivatePoPAccountQuarantined(old, next,
			"global index is corrupt and account index is absent")
	}
	for _, indexed := range accountSlots {
		order, err := db.getDBOrder(ctx, indexed.OrderID)
		if err != nil || order.PoP == nil || !order.PoP.Valid() ||
			order.AccountID != old.ID {
			return db.deactivatePoPAccountQuarantined(old, next,
				"account order reference is corrupt")
		}
		challenge, err := db.getDBChallenge(ctx, indexed.ChallengeID)
		if err != nil || challenge.AccountID != old.ID ||
			challenge.PoPOrderID != indexed.OrderID ||
			challenge.PoPSlot != indexed.Slot ||
			challenge.Type != acme.POP01 {
			return db.deactivatePoPAccountQuarantined(old, next,
				"account challenge reference is corrupt")
		}
		challenge.PoPVerifier = nil
		if challenge.Status == acme.StatusPending {
			challenge.Status = acme.StatusInvalid
		}
		encoded, err := json.Marshal(challenge)
		if err != nil {
			return err
		}
		tx.Set(challengeTable, []byte(challenge.ID), encoded)
		processing := order.Status == acme.StatusProcessing
		if order.Status != acme.StatusValid &&
			order.Status != acme.StatusInvalid {
			order.Status = acme.StatusInvalid
			order.Error = acme.NewError(acme.ErrorUnauthorizedType,
				"ACME account was deactivated")
			encoded, err := json.Marshal(order)
			if err != nil {
				return err
			}
			tx.Set(orderTable, []byte(order.ID), encoded)
		}
		if processing {
			trace, traceErr := db.readPoPTrace(order.ID)
			switch {
			case nosql.IsErrNotFound(traceErr):
				// An older finalizer could have signed without a trace.
				trace = &popTrace{
					Version: 2, Phase: popTraceIncident,
					OrderID: order.ID, AccountID: old.ID,
					ProvisionerID: order.ProvisionerID,
					FinalizerID:   "legacy-unknown", Slot: indexed.Slot,
					UpdatedAt: time.Now().UTC(),
				}
			case traceErr != nil || trace.AccountID != old.ID ||
				trace.Slot != indexed.Slot:
				return db.deactivatePoPAccountQuarantined(old, next,
					"processing trace is corrupt")
			case trace.Phase == popTraceReserved:
				// Storage is impossible before a signed-v2 trace.
				tx.Del(popTraceTable, []byte(order.ID))
				tx.Del(popTraceDERTable, []byte(order.ID))
				trace = nil
			default:
				trace.Phase = popTraceIncident
				trace.UpdatedAt = time.Now().UTC()
			}
			if trace != nil {
				encoded, err := json.Marshal(trace)
				if err != nil {
					return err
				}
				tx.Set(popTraceTable, []byte(order.ID), encoded)
			}
		}
		if challenge.Status == acme.StatusInvalid {
			authorization, err := db.getDBAuthz(ctx,
				challenge.PoPAuthzID)
			if err != nil || authorization.PoPOrderID != order.ID {
				return db.deactivatePoPAccountQuarantined(old, next,
					"account authorization reference is corrupt")
			}
			if authorization.Status == acme.StatusPending {
				authorization.Status = acme.StatusInvalid
				encoded, err := json.Marshal(authorization)
				if err != nil {
					return err
				}
				tx.Set(authzTable, []byte(authorization.ID), encoded)
			}
		}
		if slices.Contains(actualSlots, indexed) {
			tx.Del(popActiveTable, popSlotKey(indexed.Slot))
		} else {
			globalCorrupt = true
		}
	}
	tx.Set(popAccountActiveTable, []byte(old.ID), []byte("[]"))
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	tx.Set(accountTable, []byte(next.ID), encoded)
	if db.sqlShared && globalCorrupt {
		tx.Set(popMetadataTable, []byte(popSQLPoisonKey),
			[]byte("account deactivation needs repair"))
	}
	if err := db.updatePoPAtomic(tx); err != nil {
		return err
	}
	if globalCorrupt {
		db.popReady = false
		db.popPoisoned = true
		log.Print("ACME PoP admission closed: global active index requires repair after account deactivation")
	}
	return nil
}

// The account is the authority for all PoP operations. If corrupt PoP links
// prevent complete cleanup, preserve those records for repair and persist
// only deactivation. The caller holds accountMu and popMu.
func (db *DB) deactivatePoPAccountQuarantined(old, next *dbAccount,
	reason string,
) error {
	db.popReady = false
	db.popPoisoned = true
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		prior, err := json.Marshal(old)
		if err != nil {
			return err
		}
		tx.Cmp(accountTable, []byte(old.ID), prior)
	}
	tx.Set(accountTable, []byte(next.ID), encoded)
	if db.sqlShared {
		tx.Set(popMetadataTable, []byte(popSQLPoisonKey),
			[]byte("account deactivation needs repair"))
	}
	if err := db.updatePoPAtomicNoGeneration(tx); err != nil {
		return err
	}
	log.Printf("ACME PoP admission closed: account deactivated with incomplete proof cleanup (%s)", reason)
	return nil
}
