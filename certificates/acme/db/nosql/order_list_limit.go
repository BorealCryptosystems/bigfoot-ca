// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const defaultOrderListConcurrency = 16
const maxOrderListConcurrency = 1024

// SetOrderListConcurrencyLimit sets the per-process limit before serving ACME
// requests. Each CA instance applies its own bound; this is not a shared SQL
// quota. A full limiter rejects the list without waiting or reading the store.
func (db *DB) SetOrderListConcurrencyLimit(limit int) error {
	if db == nil || limit < 1 || limit > maxOrderListConcurrency {
		return errors.New("invalid ACME order list concurrency limit")
	}
	db.orderListMu.Lock()
	db.orderListSlots = make(chan struct{}, limit)
	db.orderListMu.Unlock()
	return nil
}

func (db *DB) acquireOrderList(ctx context.Context) (func(), error) {
	if db == nil || ctx == nil {
		return nil, errors.New("invalid ACME order list request")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	db.orderListMu.Lock()
	slots := db.orderListSlots
	if slots == nil {
		slots = make(chan struct{}, defaultOrderListConcurrency)
		db.orderListSlots = slots
	}
	db.orderListMu.Unlock()
	select {
	case slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slots
			return nil, err
		}
		return func() { <-slots }, nil
	default:
		return nil, acme.NewError(acme.ErrorRateLimitedType,
			"too many concurrent ACME order lists")
	}
}
