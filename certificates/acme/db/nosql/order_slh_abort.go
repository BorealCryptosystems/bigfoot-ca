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

// AbortSLHBeforeSigning invalidates a reserved order only when the same
// transaction proves that the signing claim and certificate are absent.
func (db *DB) AbortSLHBeforeSigning(ctx context.Context,
	intent acme.SLHFinalizationIntent,
) (*acme.Order, error) {
	if db == nil || !db.slhFinalizationSupported || ctx == nil ||
		ctx.Err() != nil || validateSLHFinalizationIntent(intent) != nil {
		return nil, errors.New("SLH signing abort is unavailable")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded SLH abort reads are unavailable")
	}
	recordRaw, err := getter.GetBounded(slhFinalizationTable,
		[]byte(intent.OrderID), maxSLHIntentRecordBytes)
	if err != nil {
		return nil, err
	}
	var record slhFinalizationRecord
	if decodeSLHFinalizationRecord(recordRaw, &record) != nil ||
		record.Version != slhFinalizationRecordVersion ||
		record.State != slhFinalizationReserved ||
		record.OrderID != intent.OrderID ||
		record.AccountID != intent.AccountID ||
		record.ProvisionerID != intent.ProvisionerID ||
		record.CSRHash != intent.CSRHash ||
		!bytes.Equal(record.CSRDER, intent.CSRDER) ||
		record.Serial != intent.Serial ||
		!record.NotBefore.Equal(intent.NotBefore) ||
		!record.NotAfter.Equal(intent.NotAfter) {
		return nil, errors.New("SLH signing intent is not abortable")
	}
	serialRaw, err := getter.GetBounded(slhFinalizationSerialTable,
		[]byte(intent.Serial), 255)
	if err != nil || !bytes.Equal(serialRaw, []byte(intent.OrderID)) {
		return nil, errors.New("SLH serial reservation differs")
	}
	order, err := db.getDBOrder(ctx, intent.OrderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID {
		return nil, errors.New("SLH processing order differs")
	}
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorOrderNotReadyType,
		"finalization was not authorized")
	tx := new(database.Tx)
	if err := db.setOrderV3Retention(ctx, next); err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
		return nil, err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(slhFinalizationTable, []byte(intent.OrderID), recordRaw)
	tx.Cmp(slhFinalizationSerialTable, []byte(intent.Serial), serialRaw)
	tx.Cmp(certBySerialTable, []byte(intent.Serial), nil)
	tx.Del(slhFinalizationTable, []byte(intent.OrderID))
	tx.Del(slhFinalizationSerialTable, []byte(intent.Serial))
	if err := db.db.Update(tx); err != nil {
		return nil, fmt.Errorf("SLH signing abort outcome is uncertain: %w", err)
	}
	return dbOrderToACME(next)
}
