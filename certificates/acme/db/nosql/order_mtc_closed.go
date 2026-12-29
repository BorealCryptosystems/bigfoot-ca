// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// RefreshMTCFamilyOrder ends an owned reservation only after proving its
// journal closed without its append. It preserves the binding and diagnostic;
// submitted requests remain available to the existing completion path.
// It never replays an operation or changes a single-log reservation.
func (db *DB) RefreshMTCFamilyOrder(ctx context.Context, orderID, accountID,
	provisionerID string,
) (*acme.Order, error) {
	if db == nil || ctx == nil || orderID == "" || accountID == "" || provisionerID == "" {
		return nil, acme.NewErrorISE("invalid MTC order refresh")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	old, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if old.AccountID != accountID || old.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType, "account or provisioner does not own order")
	}
	if db.mtcFamily == nil || old.Status != acme.StatusProcessing {
		return dbOrderToACME(old)
	}
	if db.sqlShared != db.mtcFamily.FencedCheckpointsReady() || old.MTC == nil || !old.MTC.Valid() || old.CertificateID != "" {
		return nil, acme.NewErrorISE("invalid MTC family reservation")
	}
	tx := new(database.Tx)
	closed, err := db.mtcFamily.CompareClosedUnsubmitted(ctx, db.db, tx,
		old.MTC.Origin, old.MTC.RequestID)
	if err != nil {
		return nil, err
	}
	if !closed {
		return dbOrderToACME(old)
	}
	next := old.clone()
	next.Status = acme.StatusInvalid
	// Only this fixed, non-sensitive diagnostic is exposed to the client.
	next.Error = acme.NewDetailedError(acme.ErrorOrderNotReadyType,
		"MTC journal closed before issuance; create a new order")
	if err := db.setOrderV3Retention(ctx, next); err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3Tx(tx, old, next); err != nil {
		return nil, err
	}
	if old.Replaces != "" {
		// The proved absence of append releases this replacement reservation.
		// Its operation ID remains consumed and the original binding remains.
		tx.Del(orderReplacementTable, []byte(old.Replaces))
	}
	if err := db.updateContext(ctx, tx); err != nil {
		return nil, err
	}
	return dbOrderToACME(next)
}
