// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// RefreshClassicProcessingV3 observes a classic order in the caller's known
// account and provisioner scope. It may return a terminal order after another
// observer completed it. This read never grants signing permission or changes
// the order, intent, reservation or result.
func (db *DB) RefreshClassicProcessingV3(ctx context.Context, orderID, accountID, provisionerID string) (*acme.Order, error) {
	if db == nil || db.db == nil || ctx == nil || !validAccountOrderID(orderID) ||
		!validAccountOrderID(accountID) || !validAccountOrderProvisionerID(provisionerID) {
		return nil, errors.New("classic order observation is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	active, err := db.orderV3Active()
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, acme.ErrNotFound
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order.AccountID != accountID || order.ProvisionerID != provisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("classic order observation scope differs")
	}
	if terminalClassicOrder(order) {
		return dbOrderToACME(order)
	}
	if order.Status != acme.StatusProcessing {
		return nil, errors.New("classic order is not processing or terminal")
	}
	if err := db.CheckClassicProcessingV3(ctx, orderID, accountID); err != nil {
		return db.refreshClassicTerminal(ctx, order, err)
	}
	return dbOrderToACME(order)
}

func terminalClassicOrder(order *dbOrder) bool {
	return order != nil && (order.Status == acme.StatusValid || order.Status == acme.StatusInvalid)
}

// One additional bounded snapshot is enough: only a complete terminal
// transition with the exact original core can supersede the failed check.
// Absence, an unchanged processing state or a read error is never success.
func (db *DB) refreshClassicTerminal(ctx context.Context, prior *dbOrder, cause error) (*acme.Order, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(cause, err)
	}
	current, err := db.loadOrderV3(ctx, prior.ID)
	if err != nil {
		return nil, fmt.Errorf("classic order check and terminal observation failed: %w", errors.Join(cause, err))
	}
	if !terminalClassicOrder(current) || current.MTC != nil ||
		!bytes.Equal(current.coreRaw, prior.coreRaw) {
		return nil, cause
	}
	return dbOrderToACME(current)
}
