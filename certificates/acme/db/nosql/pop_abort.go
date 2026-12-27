// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// AbortPoPOrder consumes an active proof when a detected signing or storage
// error occurs after reservation. The client can start a fresh order.
func (db *DB) AbortPoPOrder(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.abortPoPOrderOnce(ctx, accountID, provisionerID,
			orderID, token)
	})
}

func (db *DB) abortPoPOrderOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) error {
	if db == nil || ctx == nil || ctx.Err() != nil ||
		accountID == "" || provisionerID == "" || orderID == "" ||
		token == "" {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid PoP order abort request")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	if !db.poPFinalizerOwns(orderID, token) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer does not own this order")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order ownership is invalid")
	}
	if order.Status == acme.StatusInvalid {
		return nil
	}
	if order.Status != acme.StatusProcessing {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order is not processing issuance")
	}
	trace, err := db.readPoPTraceContext(ctx, orderID)
	if err != nil {
		return err
	}
	if !trace.matchesOrder(order) || trace.Phase != popTraceReserved ||
		trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		trace.FinalizerID != token {
		return acme.NewErrorISE("PoP order has a signed or corrupt trace")
	}
	challenge, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return err
	}
	if challenge.Status != acme.StatusValid ||
		len(challenge.PoPVerifier) != 0 {
		return acme.NewErrorISE("PoP proof state is inconsistent")
	}
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorOrderNotReadyType,
		"ML-KEM certificate issuance failed after reservation")
	return db.commitPoPTransitionWithGuardContext(ctx, slot, nil, nil,
		next, nil, true, orderID, nil)
}
