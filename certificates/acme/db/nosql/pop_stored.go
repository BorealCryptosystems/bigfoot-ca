// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// StageStoredPoPOrder marks the authority-storage boundary after its caller
// has completed storage of the exact traced chain. A crash before this commit
// leaves a signed trace, from which recovery checks the authority store again.
func (db *DB) StageStoredPoPOrder(ctx context.Context, accountID,
	provisionerID, orderID, token string, chain []*x509.Certificate,
) error {
	return db.stageStoredPoPOrder(ctx, accountID, provisionerID,
		orderID, token, chain, false)
}

func (db *DB) stageStoredPoPOrder(ctx context.Context, accountID,
	provisionerID, orderID, token string, chain []*x509.Certificate,
	recovery bool,
) error {
	return retryPoPSQLConflictError(ctx, db, func() error {
		return db.stageStoredPoPOrderOnce(ctx, accountID, provisionerID,
			orderID, token, chain, recovery)
	})
}

func (db *DB) stageStoredPoPOrderOnce(ctx context.Context, accountID,
	provisionerID, orderID, token string, chain []*x509.Certificate,
	recovery bool,
) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if db == nil || ctx == nil || accountID == "" ||
		provisionerID == "" || orderID == "" ||
		(!recovery && token == "") || len(chain) < 2 ||
		chain[0] == nil || chain[0].SerialNumber == nil {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid stored PoP certificate request")
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	db.popMu.Lock()
	defer db.popMu.Unlock()
	quarantined, err := db.poPTracePreservationQuarantinedContext(ctx)
	if err != nil {
		return err
	}
	if !quarantined {
		if err := db.capturePoPSQLGenerationContext(ctx); err != nil {
			return err
		}
		defer db.clearPoPSQLGeneration()
	}
	if (!quarantined && !db.popReady) ||
		(recovery && db.popFinalizers[orderID] != "") ||
		(!recovery && !db.poPFinalizerOwns(orderID, token)) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer is no longer authorized")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return acme.WrapErrorISE(err, "PoP account is unavailable after storage")
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID ||
		(account.Status != acme.StatusValid &&
			account.Status != acme.StatusDeactivated) ||
		(account.Status == acme.StatusValid &&
			!accountMatchesPoPProvisioner(account, provisionerID, order.PoP)) ||
		order.Status != acme.StatusProcessing && order.Status != acme.StatusInvalid {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order is no longer eligible for publication")
	}
	traceRaw, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), maxPoPTraceBytes)
	if err != nil {
		return acme.WrapErrorISE(err, "PoP signed trace is unavailable")
	}
	trace, err := decodePoPTrace(orderID, traceRaw)
	if err != nil || order.Status == acme.StatusInvalid && trace.Phase != popTraceIncident || trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		(!recovery && trace.FinalizerID != token) ||
		trace.Serial != chain[0].SerialNumber.String() ||
		!trace.Engaged ||
		(trace.Phase != popTraceSigned &&
			trace.Phase != popTraceIncident &&
			!(recovery && trace.Phase == popTraceStored)) {
		return acme.NewErrorISE("PoP signed trace is inconsistent")
	}
	stored, err := db.readPoPSignedChainContext(ctx, orderID, trace, order)
	if err != nil {
		return err
	}
	if len(stored) != len(chain) {
		return acme.NewErrorISE("PoP signed chain is unavailable")
	}
	for index, certificate := range stored {
		if chain[index] == nil ||
			!bytes.Equal(certificate.Raw, chain[index].Raw) {
			return acme.NewErrorISE("PoP stored chain differs from signed trace")
		}
	}
	if trace.Phase == popTraceStored {
		if quarantined || account.Status != acme.StatusValid {
			return acme.NewError(acme.ErrorOrderNotReadyType,
				"PoP stored result requires reconciliation")
		}
		return nil
	}
	if !trace.StoredAt.IsZero() {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP storage was already observed")
	}
	if trace.Phase == popTraceSigned {
		if !quarantined {
			ref, err := db.readPoPSlotContext(ctx, trace.Slot)
			if err != nil {
				return err
			}
			if ref.OrderID != orderID {
				return acme.NewErrorISE("PoP signed slot is inconsistent")
			}
		}
		trace.Phase = popTraceStored
	}
	observedAt, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	trace.UpdatedAt = observedAt.UTC()
	trace.StoredAt = trace.UpdatedAt
	encoded, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(accountID), accountRaw)
	}
	tx.Cmp(popTraceTable, []byte(orderID), traceRaw)
	tx.Set(popTraceTable, []byte(orderID), encoded)
	update := db.updatePoPAtomicContext
	if quarantined {
		update = db.updatePoPAtomicNoGenerationContext
	}
	if err := update(ctx, tx); err != nil {
		return err
	}
	if quarantined || account.Status != acme.StatusValid ||
		trace.Phase == popTraceIncident {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP stored result requires reconciliation")
	}
	return nil
}
