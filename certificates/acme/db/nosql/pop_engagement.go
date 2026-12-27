// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// ClaimPoPSigning records the one authorized signing invocation immediately
// before the authority calls its signer. Reservation alone never grants this
// claim after account deactivation. An uncertain claim stays in processing;
// recovery cannot invoke the signer again.
func (db *DB) ClaimPoPSigning(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.claimPoPSigningOnce(ctx, accountID,
			provisionerID, orderID, token)
	})
}

func (db *DB) claimPoPSigningOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) error {
	if db == nil || ctx == nil || ctx.Err() != nil ||
		accountID == "" || provisionerID == "" ||
		orderID == "" || token == "" {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid PoP signing claim")
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	if !db.popReady || db.popPoisoned ||
		!db.poPFinalizerOwns(orderID, token) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP signing claim is unavailable")
	}
	if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	if db.sqlShared {
		return db.claimPoPSQLSigning(ctx, accountID,
			provisionerID, orderID, token)
	}
	account, _, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return err
	}
	if account.Status != acme.StatusValid {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID ||
		order.Status != acme.StatusProcessing ||
		!clock.Now().Before(order.ExpiresAt) ||
		!poPAccountMaySign(account, provisionerID, order.PoP) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order is ineligible for signing")
	}
	trace, err := db.readPoPTraceContext(ctx, orderID)
	if err != nil {
		return err
	}
	if !trace.checkDecision(ctx) || !trace.matchesOrder(order) || trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		trace.FinalizerID != token ||
		(trace.Phase != popTraceReserved &&
			trace.Phase != popTraceEngaged) {
		return acme.NewErrorISE("PoP signing intent is inconsistent")
	}
	challenge, slot, err := db.activePoPChallenge(ctx, order)
	if err != nil {
		return err
	}
	if slot != trace.Slot ||
		challenge.Status != acme.StatusValid ||
		len(challenge.PoPVerifier) != 0 {
		return acme.NewErrorISE("PoP signing proof is inconsistent")
	}
	ready, err := db.poPAuthorizationsReady(ctx, order, nil)
	if err != nil {
		return err
	}
	if !ready {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order authorizations are incomplete")
	}
	if trace.Phase == popTraceEngaged {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP signer was already claimed")
	}
	trace.Phase = popTraceEngaged
	trace.Engaged = true
	trace.UpdatedAt = clock.Now().UTC()
	encoded, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if err := db.fencePoPRevisionContext(ctx, tx, trace); err != nil {
		return err
	}
	if err := trace.compareSerial(tx); err != nil {
		return err
	}
	tx.Set(popTraceTable, []byte(orderID), encoded)
	return db.updatePoPBeforeSigningContext(ctx, tx, order.ExpiresAt)
}
