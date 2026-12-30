// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// PublishClassicLocalSignedResult makes an already persisted certificate
// visible in ACME. It never invokes the signer. An inactive account does not
// erase an issuance proven by the earlier one-use signing engagement.
func (db *DB) PublishClassicLocalSignedResult(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicLocalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return nil, errors.New("local publication unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, errors.New("local publication requires v3 orders")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded local reads unavailable")
	}
	intent, intentRaw, err := db.readClassicLocalIntent(orderID)
	if err != nil {
		return nil, err
	}
	resultRecord, resultRaw, err := db.readClassicLocalResult(orderID)
	if err != nil {
		return nil, err
	}
	result, err := classicLocalRecoveredView(intent, resultRecord)
	if err != nil {
		return nil, err
	}
	validated := acme.ClassicLocalValidationView(result)
	startRaw, err := db.readClassicLocalStart(orderID)
	var started classicLocalStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != result.IntentDigest {
		return nil, errors.New("local signing start differs from result")
	}
	registry, leaf, attribution, err := db.readClassicSQLCAReceipt(
		validated, getter)
	if err != nil {
		return nil, err
	}
	certificate, err := classicSQLCertificateFromResult(validated)
	if err != nil {
		return nil, err
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil || order == nil ||
		order.AccountID != intent.AccountID ||
		!reflect.DeepEqual(order.Assignment, intent.Assignment) ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("local order differs from intent")
	}
	public, err := dbOrderToACME(order)
	if err != nil || acme.ValidateClassicSQLIssuedOrder(public,
		validated) != nil {
		return nil, errors.New("local signed leaf differs from order")
	}
	if order.Status == acme.StatusValid {
		if err := db.verifyPublishedClassicSQLResult(order,
			validated, certificate, getter); err != nil {
			return nil, err
		}
		return dbOrderToACME(order)
	}
	if order.Status != acme.StatusProcessing || order.CertificateID != "" {
		return nil, errors.New("local order is not processing")
	}
	if !resultRecord.CompletedBeforeExpiry {
		return nil, acme.ErrClassicFinalizationUncertain
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(intent.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != intent.AccountID ||
		account.ProvisionerID != intent.ProvisionerID {
		return nil, errors.New("local account identity changed")
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(intent.Serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != intent.OrderID ||
		serial.Serial != intent.Serial ||
		serial.IssuerFingerprint != intent.IssuerFingerprint {
		return nil, errors.New("local serial reservation changed")
	}
	certRecord, actualSerial, err := certificateRecord(certificate)
	if err != nil || actualSerial != result.Serial {
		return nil, errors.New("local certificate record differs")
	}
	certRaw, err := json.Marshal(certRecord)
	if err != nil || len(certRaw) > maxClassicSQLCertificateRecordBytes {
		return nil, errors.New("local ACME certificate exceeds limit")
	}
	serialIndex, err := json.Marshal(&dbSerial{
		Serial: result.Serial, CertificateID: certificate.ID,
	})
	if err != nil || len(serialIndex) > classicOwnerRecordLimit {
		return nil, errors.New("local serial index exceeds limit")
	}
	next := order.clone()
	next.Status = acme.StatusValid
	next.CertificateID = certificate.ID
	if err := db.setOrderV3RetentionFromCertificateWithContext(ctx,
		next, certificate); err != nil {
		return nil, err
	}
	// The order and quota are separate bounded reads. Another publisher can
	// commit between them, before our transaction is even assembled. Confirm
	// only its exact durable result; never retry the transition or the signer.
	observePublication := func(cause error) (*acme.Order, error) {
		current, readErr := db.loadOrderV3(ctx, orderID)
		if readErr == nil && current != nil &&
			current.Status == acme.StatusValid &&
			bytes.Equal(current.coreRaw, order.coreRaw) &&
			reflect.DeepEqual(current.Assignment, intent.Assignment) &&
			db.verifyPublishedClassicSQLResult(current,
				validated, certificate, getter) == nil {
			return dbOrderToACME(current)
		}
		return nil, cause
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
		return observePublication(err)
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(intent.AccountID), accountRaw)
	tx.Cmp(classicFinalizationTable, []byte(orderID), intentRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(orderID), resultRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(orderID), startRaw)
	tx.Cmp(classicFinalizationSerialTable, []byte(result.Serial), serialRaw)
	tx.Cmp(classicSQLCARegistryTable, []byte(result.Serial), registry)
	tx.Cmp(classicSQLCALeafTable, []byte(result.Serial), leaf)
	tx.Cmp(classicSQLCADataTable, []byte(result.Serial), attribution)
	tx.Cmp(certTable, []byte(certificate.ID), nil)
	tx.Cmp(certBySerialTable, []byte(result.Serial), nil)
	tx.Set(certTable, []byte(certificate.ID), certRaw)
	tx.Set(certBySerialTable, []byte(result.Serial), serialIndex)
	if err := db.updateClassicJournal(ctx, tx, intent.Assignment); err != nil {
		return observePublication(fmt.Errorf("local publication effect is uncertain: %w", err))
	}
	return dbOrderToACME(next)
}
