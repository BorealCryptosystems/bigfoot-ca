// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func (db *DB) RefreshPoPOrder(ctx context.Context, accountID,
	provisionerID, orderID string,
) (*acme.Order, error) {
	return retryPoPSQLConflict(ctx, db, func() (*acme.Order, error) {
		return db.refreshPoPOrderOnce(ctx, accountID, provisionerID,
			orderID)
	})
}

func (db *DB) refreshPoPOrderOnce(ctx context.Context, accountID,
	provisionerID, orderID string,
) (*acme.Order, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if ctx == nil || accountID == "" ||
		provisionerID == "" || orderID == "" {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid PoP order lookup")
	}
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return nil, err
	}
	defer db.clearPoPSQLGeneration()
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order ownership or key binding is invalid")
	}
	if order.Status == acme.StatusValid ||
		order.Status == acme.StatusInvalid {
		return db.getPoPOrder(ctx, orderID)
	}
	if !db.popReady {
		return nil, acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP reconciliation is required")
	}
	if order.Status == acme.StatusPending ||
		order.Status == acme.StatusReady ||
		order.Status == acme.StatusProcessing {
		challenge, slot, err := db.activePoPChallenge(ctx, order)
		if err != nil {
			return nil, err
		}
		if challenge == nil {
			return nil, acme.NewErrorISE("active PoP order has no challenge slot")
		}
		now, err := db.orderNow(ctx)
		if err != nil {
			return nil, err
		}
		if !now.Before(order.ExpiresAt) {
			if err := db.reconcilePoPSlot(ctx, slot,
				now, false); err != nil {
				return nil, err
			}
		}
	}
	return db.getPoPOrder(ctx, orderID)
}

// ReservePoPOrder makes certificate creation single-flight for this order.
// The finalizer is the only caller permitted to sign after this transition.
func (db *DB) ReservePoPOrder(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) (*acme.Order, error) {
	return retryPoPSQLConflict(ctx, db, func() (*acme.Order, error) {
		return db.reservePoPOrderOnce(ctx, accountID, provisionerID,
			orderID, token)
	})
}

func (db *DB) reservePoPOrderOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) (*acme.Order, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if ctx == nil || accountID == "" ||
		provisionerID == "" || orderID == "" || token == "" {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"invalid PoP order reservation")
	}
	// Keep account key rollover and deactivation outside the reservation.
	// Shared SQL handles additionally compare the complete account row.
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.poPFinalizerOwns(orderID, token) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer does not own this order")
	}
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return nil, err
	}
	defer db.clearPoPSQLGeneration()
	if !db.popReady {
		return nil, acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP reconciliation is required")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order ownership or key binding is invalid")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, err
	}
	if order.Status != acme.StatusReady ||
		order.CertificateID != "" ||
		!now.Before(order.ExpiresAt) {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order is not ready for issuance")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if !poPAccountMaySign(account, order.ProvisionerID, order.PoP) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account or key is no longer authorized")
	}
	challenge, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return nil, err
	}
	if challenge.Status != acme.StatusValid ||
		len(challenge.PoPVerifier) != 0 {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP proof has not been consumed")
	}
	ready, err := db.poPAuthorizationsReady(ctx, order, nil)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order authorizations are incomplete")
	}
	next := order.clone()
	next.Status = acme.StatusProcessing
	if _, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), 1); !nosql.IsErrNotFound(err) {
		if err == nil {
			return nil, acme.NewErrorISE("PoP order already has a durable trace")
		}
		return nil, err
	}
	decision, ok := casapi.KEMIssuanceDecisionFromContext(ctx)
	if !ok || !poPDecisionMatchesOrder(decision, order) {
		return nil, acme.NewErrorISE("PoP issuance decision is unavailable")
	}
	trace := popTrace{
		Decision: decision,
		Request:  poPRequestIdentity(order.PoP.Profile, order.PoP.OrderPayload),
		Version:  3, Phase: popTraceReserved, OrderID: orderID,
		AccountID: accountID, ProvisionerID: provisionerID,
		FinalizerID: token, Slot: slot, UpdatedAt: now.UTC(),
	}
	encodedTrace, err := json.Marshal(trace)
	if len(encodedTrace) > maxPoPTraceBytes {
		return nil, acme.NewErrorISE("PoP issuance trace exceeds its bound")
	}
	if err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(accountID), accountRaw)
	}
	if err := db.putPoPOrderTransitionTxWithContext(ctx, tx, next, nil); err != nil {
		return nil, err
	}
	if err := db.fencePoPRevisionContext(ctx, tx, &trace); err != nil {
		return nil, err
	}
	if err := trace.reserveSerial(tx); err != nil {
		return nil, err
	}
	tx.Cmp(popTraceTable, []byte(orderID), nil)
	tx.Set(popTraceTable, []byte(orderID), encodedTrace)
	if err := db.updatePoPBeforeSigningContext(ctx, tx, order.ExpiresAt); err != nil {
		return nil, err
	}
	return db.getPoPOrder(ctx, orderID)
}
