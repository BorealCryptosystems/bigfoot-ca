// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// AbortClassicExternalBeforeSigning invalidates a reserved order only if
// the one-use provider claim and result are both provably absent in the same
// transaction. A timeout or unknown COMMIT outcome must not call this path.
func (db *DB) AbortClassicExternalBeforeSigning(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return nil, errors.New("external signing abort unavailable")
	}
	intent, intentRaw, err := db.readClassicExternalIntent(orderID)
	if err != nil {
		return nil, err
	}
	if _, err := db.readClassicExternalStart(orderID); err == nil {
		return nil, errors.New("external signing already engaged")
	} else if !database.IsErrNotFound(err) {
		return nil, err
	}
	if _, _, err := db.readClassicExternalResult(orderID); err == nil {
		return nil, errors.New("external signed result already exists")
	} else if !database.IsErrNotFound(err) {
		return nil, err
	}
	getter := db.db.(boundedPointGetter)
	operationKey := classicExternalOperationKey(intent.OperationID)
	operationRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		operationKey, maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(operationRaw, []byte(orderID)) {
		return nil, errors.New("external operation reservation differs")
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing ||
		order.CertificateID != "" ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("external processing order differs")
	}
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorOrderNotReadyType,
		"finalization was not authorized")
	if err := db.setOrderV3Retention(ctx, next); err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
		return nil, err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(classicFinalizationTable, []byte(orderID), intentRaw)
	tx.Cmp(classicFinalizationSerialTable, operationKey, operationRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(orderID), nil)
	tx.Cmp(classicFinalizationResultTable, []byte(orderID), nil)
	tx.Del(classicFinalizationTable, []byte(orderID))
	tx.Del(classicFinalizationSerialTable, operationKey)
	if err := db.db.Update(tx); err != nil {
		return nil, fmt.Errorf("external abort effect is uncertain: %w", err)
	}
	return dbOrderToACME(next)
}
