// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

// Each order has one finalization path. The largest path retains an intent,
// one-shot claim, one result slot (raw or verified), serial and external
// operation reservations. Promotion replaces the raw response in that slot.
// The other paths are
// bounded by the same amount: SLH uses the same intent/result bounds, while
// PoP retains at most two encoded DER-chain bounds and the bounded attribution trace. The
// account counter charges the reservation before any signing effect, so it
// is a conservative capacity counter rather than physical SQL/page usage.
const maxOrderV3ProofReservationBytes = maxClassicSQLIntentRecordBytes + maxClassicSQLResultRecordBytes +
	maxClassicExternalStartRecordBytes + classicOwnerRecordLimit +
	6*maxAccountOrderIDBytes

var _ [maxOrderV3ProofReservationBytes -
	(2*composite.MaxTransportChainDERBytes + maxPoPTraceBytes +
		2*maxAccountOrderIDBytes)]byte
var _ [maxOrderV3ProofReservationBytes -
	(maxSLHIntentRecordBytes + maxSLHResultRecordBytes +
		maxSLHProcessingIndexBytes +
		3*maxAccountOrderIDBytes)]byte

type orderV3ProofReservation struct {
	Version       int    `json:"version"`
	OrderID       string `json:"orderID"`
	AccountID     string `json:"accountID"`
	ReservedBytes uint64 `json:"reservedBytes"`
}

func (db *DB) reserveOrderV3ProofTx(tx *database.Tx,
	order *dbOrder,
) (int64, error) {
	if tx == nil || order == nil || !validAccountOrderID(order.ID) ||
		!validAccountOrderID(order.AccountID) {
		return 0, errors.New("invalid ACME proof quota reservation")
	}
	value, err := marshalOrderJSON(orderV3ProofReservation{
		Version:       3,
		OrderID:       order.ID,
		AccountID:     order.AccountID,
		ReservedBytes: maxOrderV3ProofReservationBytes,
	}, maxOrderV3QuotaRecordBytes)
	if err != nil {
		return 0, err
	}
	charge := uint64(maxOrderV3ProofReservationBytes) +
		uint64(len(order.ID)+len(value))
	if charge > ^uint64(0)>>1 {
		return 0, errors.New("ACME proof quota reservation overflows")
	}
	tx.Cmp(orderV3ProofReservationTable, []byte(order.ID), nil)
	tx.Set(orderV3ProofReservationTable, []byte(order.ID), value)
	return int64(charge), nil
}

func readOrderV3ProofReservation(raw []byte,
	order *dbOrder,
) (orderV3ProofReservation, error) {
	var reservation orderV3ProofReservation
	if order == nil || canonicalOrderJSON(raw, &reservation,
		maxOrderV3QuotaRecordBytes) != nil || reservation.Version != 3 ||
		reservation.OrderID != order.ID ||
		reservation.AccountID != order.AccountID ||
		reservation.ReservedBytes != maxOrderV3ProofReservationBytes {
		return orderV3ProofReservation{},
			errors.New("invalid ACME proof quota reservation")
	}
	return reservation, nil
}
