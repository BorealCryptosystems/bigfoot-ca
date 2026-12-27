// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// incidentPoPOrder preserves a signed outcome while removing an expired or
// unauthorized order from active issuance. The incident still counts toward
// both PoP capacity limits until its outcome is established by repair.
// The caller holds popMu.
func (db *DB) incidentPoPOrder(order *dbOrder, challenge *dbChallenge,
	slot int, trace *popTrace, guard *poPTimeGuard,
) error {
	return db.incidentPoPOrderContext(context.Background(), order, challenge, slot, trace, guard)
}

func (db *DB) incidentPoPOrderContext(ctx context.Context, order *dbOrder, challenge *dbChallenge,
	slot int, trace *popTrace, guard *poPTimeGuard,
) error {
	if order == nil || trace == nil ||
		(trace.Phase != popTraceEngaged && trace.Phase != popTraceSigned &&
			trace.Phase != popTraceStored &&
			trace.Phase != popTraceIncident) {
		return acme.NewErrorISE("invalid PoP incident transition")
	}
	return db.finishPoPIncidentContext(ctx, order, challenge, slot, trace, nil, guard)
}

func (db *DB) finishPoPIncident(order *dbOrder, challenge *dbChallenge,
	slot int, trace *popTrace, authorization *dbAuthz, guard *poPTimeGuard,
) error {
	return db.finishPoPIncidentContext(context.Background(), order, challenge, slot, trace, authorization, guard)
}

func (db *DB) finishPoPIncidentContext(ctx context.Context, order *dbOrder, challenge *dbChallenge,
	slot int, trace *popTrace, authorization *dbAuthz, guard *poPTimeGuard,
) error {
	if trace == nil || !trace.Engaged || trace.AccountID != order.AccountID ||
		trace.OrderID != order.ID || trace.ProvisionerID != order.ProvisionerID ||
		trace.Slot != slot || order.Status != acme.StatusProcessing {
		return acme.NewErrorISE("invalid PoP incident ownership")
	}
	accountSlots, err := db.readPoPAccountSlotsContext(ctx, order.AccountID,
		db.popCapacity)
	if err != nil {
		return err
	}
	accountSlots, err = removePoPAccountSlot(accountSlots,
		popAccountRef{Slot: slot, OrderID: order.ID,
			ChallengeID: challenge.ID})
	if err != nil {
		return err
	}
	// The order is terminal even when the signer has not returned yet.
	// Preserve the exclusive claim and its quota independently of ACME status.
	before, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	trace.Phase = popTraceIncident
	trace.UpdatedAt = clock.Now().UTC()
	tx := new(database.Tx)
	tx.Cmp(popTraceTable, []byte(order.ID), before)
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorOrderNotReadyType, "PoP order is no longer eligible for publication")
	if err := db.putPoPOrderTransitionTxWithContext(ctx, tx, next, nil); err != nil {
		return err
	}
	if authorization != nil {
		db.authzIndexMu.Lock()
		defer db.authzIndexMu.Unlock()
		if err := db.stagePoPAuthorizationContext(ctx, tx, authorization); err != nil {
			return err
		}
	}
	for _, record := range []struct {
		table []byte
		key   string
		value any
	}{
		{popTraceTable, order.ID, trace},
		{popAccountActiveTable, order.AccountID, accountSlots},
	} {
		encoded, err := json.Marshal(record.value)
		if err != nil {
			return err
		}
		tx.Set(record.table, []byte(record.key), encoded)
	}
	tx.Del(popActiveTable, popSlotKey(slot))
	if db.sqlShared && guard != nil {
		tx.AssertAtOrAfterServerTime(guard.deadline)
	}
	return db.updatePoPAtomicContext(ctx, tx)
}
