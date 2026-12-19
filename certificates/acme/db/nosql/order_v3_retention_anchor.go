// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxOrderV3RetentionAnchorBytes = 512

var orderV3RetentionAnchorPrefix = []byte("retention-anchor-v1|")

// The timestamp is sampled only after the exact terminal state is read from
// the committed SQL store. It therefore cannot predate that state's commit
// when the SQL server clock is kept monotonic by the deployment.
type orderV3RetentionAnchor struct {
	Version    int               `json:"version"`
	OrderID    string            `json:"orderID"`
	AccountID  string            `json:"accountID"`
	Status     acme.Status       `json:"status"`
	StateHash  [sha256.Size]byte `json:"stateHash"`
	ObservedAt time.Time         `json:"observedAt"`
}

func orderV3RetentionAnchorKey(orderID string) ([]byte, error) {
	if !validAccountOrderID(orderID) {
		return nil, errors.New("invalid ACME retention anchor identity")
	}
	key := make([]byte, 0, len(orderV3RetentionAnchorPrefix)+len(orderID))
	key = append(key, orderV3RetentionAnchorPrefix...)
	return append(key, orderID...), nil
}

// reserveOrderV3RetentionAnchor returns an existing bound anchor or reserves
// the first post-commit observation. The caller compares the exact state and
// index in the same transaction. An absent anchor never authorizes deletion.
func (db *DB) reserveOrderV3RetentionAnchor(ctx context.Context,
	tx *database.Tx, order *dbOrder, now time.Time,
) ([]byte, []byte, time.Time, bool, error) {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		tx == nil || order == nil || len(order.stateRaw) == 0 ||
		(order.Status != acme.StatusValid && order.Status != acme.StatusInvalid) ||
		order.terminalAt == nil || order.retainUntil == nil || now.IsZero() ||
		now.Before(*order.terminalAt) {
		return nil, nil, time.Time{}, false,
			errors.New("invalid SQL ACME retention observation")
	}
	key, err := orderV3RetentionAnchorKey(order.ID)
	if err != nil {
		return nil, nil, time.Time{}, false, err
	}
	limits, policyRaw, err := db.readOrderV3Limits()
	if err != nil {
		return nil, nil, time.Time{}, false, err
	}
	tx.Cmp(orderV3MetaTable, orderV3QuotaPolicyKey, policyRaw)
	minimum := limits.InvalidRetention
	if order.Status == acme.StatusValid {
		minimum = limits.ValidMinimumRetention
	}
	if minimum <= 0 {
		return nil, nil, time.Time{}, false,
			errors.New("invalid SQL ACME retention minimum")
	}
	if minimum < defaultOrderV3Retention {
		minimum = defaultOrderV3Retention
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, nil, time.Time{}, false,
			errors.New("bounded SQL ACME retention reads are unavailable")
	}
	wire, err := getter.GetBounded(orderV3MetaTable, key,
		maxOrderV3RetentionAnchorBytes)
	if nosql.IsErrNotFound(err) {
		anchor := orderV3RetentionAnchor{
			Version:    1,
			OrderID:    order.ID,
			AccountID:  order.AccountID,
			Status:     order.Status,
			StateHash:  sha256.Sum256(order.stateRaw),
			ObservedAt: now,
		}
		wire, err = marshalOrderJSON(anchor, maxOrderV3RetentionAnchorBytes)
		if err != nil {
			return nil, nil, time.Time{}, false, err
		}
		tx.Cmp(orderV3MetaTable, key, nil)
		tx.AssertAtOrAfterServerTime(now)
		tx.Set(orderV3MetaTable, key, wire)
		return nil, nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, nil, time.Time{}, false, err
	}
	var anchor orderV3RetentionAnchor
	if canonicalOrderJSON(wire, &anchor,
		maxOrderV3RetentionAnchorBytes) != nil ||
		anchor.Version != 1 || anchor.OrderID != order.ID ||
		anchor.AccountID != order.AccountID || anchor.Status != order.Status ||
		anchor.StateHash != sha256.Sum256(order.stateRaw) ||
		anchor.ObservedAt.IsZero() ||
		anchor.ObservedAt.Before(*order.terminalAt) ||
		now.Before(anchor.ObservedAt) {
		return nil, nil, time.Time{}, false,
			errors.New("SQL ACME retention anchor differs from terminal state")
	}
	deadline := anchor.ObservedAt.Add(minimum)
	if deadline.Before(anchor.ObservedAt) {
		return nil, nil, time.Time{}, false,
			errors.New("invalid SQL ACME retention deadline")
	}
	return key, wire, deadline, true, nil
}
