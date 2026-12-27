// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql"
)

// popAccountRef is committed with the order and verifier. It allows account
// deactivation even when an unrelated global slot is damaged.
type popAccountRef struct {
	Slot        int    `json:"slot"`
	OrderID     string `json:"orderID"`
	ChallengeID string `json:"challengeID"`
}

func (db *DB) readPoPAccountSlots(accountID string, capacity int) ([]popAccountRef, error) {
	return db.readPoPAccountSlotsContext(context.Background(), accountID, capacity)
}

func (db *DB) readPoPAccountSlotsContext(ctx context.Context, accountID string, capacity int) ([]popAccountRef, error) {
	limit := db.popAccountCapacity
	if limit == 0 {
		limit = config.MaxPoPAccountOrders
	}
	if limit < 0 || limit > config.MaxPoPActiveOrders {
		return nil, errors.New("ACME PoP account capacity is out of range")
	}
	maxBytes := limit * (2*idLen + 80)
	encoded, err := db.getBoundedContext(ctx, popAccountActiveTable,
		[]byte(accountID), maxBytes)
	if nosql.IsErrNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// IDs are generated at idLen bytes. The envelope includes slot digits.
	if len(encoded) > maxBytes {
		return nil, errors.New("ACME PoP account index exceeds its size bound")
	}
	var refs []popAccountRef
	if err := json.Unmarshal(encoded, &refs); err != nil {
		return nil, errors.New("ACME PoP account index is corrupt")
	}
	if len(refs) > limit {
		return nil, errors.New("ACME PoP account index exceeds qualified capacity")
	}
	seen := make(map[int]struct{}, len(refs))
	for _, ref := range refs {
		if ref.Slot < 0 || ref.Slot >= capacity ||
			ref.OrderID == "" || ref.ChallengeID == "" {
			return nil, errors.New("ACME PoP account index reference is invalid")
		}
		if _, duplicate := seen[ref.Slot]; duplicate {
			return nil, errors.New("ACME PoP account index contains a duplicate")
		}
		seen[ref.Slot] = struct{}{}
	}
	if !slices.IsSortedFunc(refs, func(a, b popAccountRef) int {
		return a.Slot - b.Slot
	}) {
		return nil, errors.New("ACME PoP account index is not sorted")
	}
	return refs, nil
}

func removePoPAccountSlot(refs []popAccountRef, target popAccountRef) ([]popAccountRef, error) {
	index := slices.Index(refs, target)
	if index < 0 {
		return nil, errors.New("ACME PoP account index has no active slot")
	}
	next := append([]popAccountRef(nil), refs...)
	return slices.Delete(next, index, index+1), nil
}
