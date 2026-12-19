// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
	"go.step.sm/crypto/clock"
)

// incidentPoPOrder preserves a signed outcome while removing an expired or
// unauthorized order from active issuance. The incident still counts toward
// both PoP capacity limits until its outcome is established by repair.
// The caller holds popMu.
func (db *DB) incidentPoPOrder(order *dbOrder, challenge *dbChallenge,
	slot int, trace *popTrace, guard *poPTimeGuard,
) error {
	if order == nil || trace == nil ||
		(trace.Phase != popTraceEngaged && trace.Phase != popTraceSigned &&
			trace.Phase != popTraceStored &&
			trace.Phase != popTraceIncident) {
		return acme.NewErrorISE("invalid PoP incident transition")
	}
	accountSlots, err := db.readPoPAccountSlots(order.AccountID,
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
	// The signed outcome is unresolved. The order remains processing until
	// reconciliation can prove a complete certificate or no emission.
	trace.Phase = popTraceIncident
	trace.UpdatedAt = clock.Now().UTC()
	tx := new(database.Tx)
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
	return db.updatePoPAtomic(tx)
}
