// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// AbortClassicLocalBeforeSigning invalidates a reserved order only when the
// absence of both the one-use signing start and a signed result is proved by
// the same CAS that changes the order. Callers use it after a definitive
// claim refusal, never after storage, timeout or COMMIT uncertainty.
func (db *DB) AbortClassicLocalBeforeSigning(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicLocalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return nil, errors.New("local signing abort unavailable")
	}
	intent, intentRaw, err := db.readClassicLocalIntent(orderID)
	if err != nil {
		return nil, err
	}
	getter := db.db.(boundedPointGetter)
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(intent.Serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, err
	}
	var serial classicSQLSerialRecord
	if json.Unmarshal(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != intent.OrderID ||
		serial.Serial != intent.Serial ||
		serial.IssuerFingerprint != intent.IssuerFingerprint {
		return nil, errors.New("local serial reservation differs")
	}
	if _, err := db.readClassicLocalStart(orderID); err == nil {
		return nil, errors.New("local signing already engaged")
	} else if !database.IsErrNotFound(err) {
		return nil, err
	}
	if _, _, err := db.readClassicLocalResult(orderID); err == nil {
		return nil, errors.New("local signed result already exists")
	} else if !database.IsErrNotFound(err) {
		return nil, err
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing ||
		order.CertificateID != "" ||
		order.AccountID != intent.AccountID ||
		!reflect.DeepEqual(order.Assignment, intent.Assignment) ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("local processing order differs from intent")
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
	tx.Cmp(classicFinalizationSerialTable, []byte(intent.Serial), serialRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(orderID), nil)
	tx.Cmp(classicFinalizationResultTable, []byte(orderID), nil)
	tx.Del(classicFinalizationTable, []byte(orderID))
	tx.Del(classicFinalizationSerialTable, []byte(intent.Serial))
	if err := db.db.Update(tx); err != nil {
		return nil, fmt.Errorf("local signing abort is uncertain: %w", err)
	}
	return dbOrderToACME(next)
}
