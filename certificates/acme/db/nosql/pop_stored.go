// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// StageStoredPoPOrder marks the authority-storage boundary after its caller
// has completed storage of the exact traced chain. A crash before this commit
// leaves signed-v2, from which recovery checks the authority store again.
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
	if db == nil || ctx == nil || ctx.Err() != nil || accountID == "" ||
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
	if err := db.capturePoPSQLGeneration(); err != nil {
		return err
	}
	defer db.clearPoPSQLGeneration()
	if db.popPoisoned || !db.popReady ||
		(recovery && db.popFinalizers[orderID] != "") ||
		(!recovery && !db.poPFinalizerOwns(orderID, token)) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP finalizer is no longer authorized")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil || account.Status != acme.StatusValid {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil || order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID ||
		order.ProvisionerID != provisionerID ||
		!accountMatchesPoPProvisioner(account, provisionerID, order.PoP) ||
		order.Status != acme.StatusProcessing ||
		!time.Now().Before(order.ExpiresAt) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order is no longer eligible for publication")
	}
	trace, err := db.readPoPTrace(orderID)
	if err != nil || trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		(!recovery && trace.FinalizerID != token) ||
		trace.Serial != chain[0].SerialNumber.String() ||
		(trace.Phase != popTraceSigned &&
			!(recovery && trace.Phase == popTraceStored)) {
		return acme.NewErrorISE("PoP signed trace is inconsistent")
	}
	stored, err := db.readPoPSignedChain(orderID, trace, order)
	if err != nil || len(stored) != len(chain) {
		return acme.NewErrorISE("PoP signed chain is unavailable")
	}
	for index, certificate := range stored {
		if chain[index] == nil ||
			!bytes.Equal(certificate.Raw, chain[index].Raw) {
			return acme.NewErrorISE("PoP stored chain differs from signed trace")
		}
	}
	if trace.Phase == popTraceStored {
		return nil
	}
	ref, err := db.readPoPSlot(trace.Slot)
	if err != nil || ref.OrderID != orderID {
		return acme.NewErrorISE("PoP signed slot is inconsistent")
	}
	trace.Phase = popTraceStored
	trace.UpdatedAt = time.Now().UTC()
	encoded, err := json.Marshal(trace)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if db.sqlShared {
		tx.Cmp(accountTable, []byte(accountID), accountRaw)
	}
	tx.Set(popTraceTable, []byte(orderID), encoded)
	return db.updatePoPAtomic(tx)
}
