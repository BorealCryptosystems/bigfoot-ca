// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

var classicExternalCARegistryTable = []byte("classic_external_ca_certificates_v1")

func classicExternalCAValue(result acme.ClassicExternalRecoveredResult,
) authoritydb.ClassicExternalCACertificate {
	return authoritydb.ClassicExternalCACertificate{
		OrderID: result.OrderID, AccountID: result.AccountID,
		ProvisionerID: result.ProvisionerID,
		OperationID:   result.OperationID,
		CSRHash:       result.CSRHash, IntentDigest: result.IntentDigest,
		Serial:              result.Serial,
		IssuerFingerprint:   result.IssuerFingerprint,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	}
}

func (db *DB) readClassicExternalCAReceipt(
	result acme.ClassicExternalRecoveredResult,
	getter boundedPointGetter,
) (registry, leaf, attribution []byte, err error) {
	expected := classicExternalCAValue(result)
	digest, err := authoritydb.ClassicExternalCARecordDigest(expected)
	if err != nil {
		return nil, nil, nil, err
	}
	key := []byte(result.Serial)
	registry, err = getter.GetBounded(classicExternalCARegistryTable,
		key, maxClassicSQLResultRecordBytes)
	if err != nil || sha256.Sum256(registry) != digest {
		return nil, nil, nil, errors.New("external CA registry differs")
	}
	leaf, err = getter.GetBounded(classicSQLCALeafTable,
		key, len(result.ChainDER[0]))
	if err != nil || !bytes.Equal(leaf, result.ChainDER[0]) {
		return nil, nil, nil, errors.New("external CA leaf differs")
	}
	attribution, err = getter.GetBounded(classicSQLCADataTable,
		key, maxClassicSQLCAAttributionBytes)
	if err != nil || !bytes.Equal(attribution,
		result.CertificateDataJSON) {
		return nil, nil, nil, errors.New("external CA attribution differs")
	}
	return registry, leaf, attribution, nil
}

func classicExternalCertificateFromResult(
	result acme.ClassicExternalRecoveredResult,
) (*acme.Certificate, error) {
	if len(result.ChainDER) == 0 {
		return nil, errors.New("external chain is absent")
	}
	chain := make([]*x509.Certificate, 0, len(result.ChainDER))
	for _, der := range result.ChainDER {
		certificate, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(certificate.Raw, der) {
			return nil, errors.New("external chain is invalid")
		}
		chain = append(chain, certificate)
	}
	idSource := sha256.Sum256(append([]byte(result.OrderID+"|"),
		result.IntentDigest[:]...))
	return &acme.Certificate{
		ID:        hex.EncodeToString(idSource[:]),
		AccountID: result.AccountID, OrderID: result.OrderID,
		Leaf: chain[0], Intermediates: chain[1:],
	}, nil
}

func (db *DB) verifyPublishedClassicExternalResult(order *dbOrder,
	result acme.ClassicExternalRecoveredResult,
	certificate *acme.Certificate, getter boundedPointGetter,
) error {
	if order == nil || certificate == nil ||
		order.Status != acme.StatusValid ||
		order.CertificateID != certificate.ID ||
		order.AccountID != result.AccountID ||
		order.ProvisionerID != result.ProvisionerID {
		return errors.New("external published order differs")
	}
	storedRaw, err := getter.GetBounded(certTable, []byte(certificate.ID),
		maxClassicSQLCertificateRecordBytes)
	if err != nil {
		return err
	}
	stored, err := decodeDBCertificate(certificate.ID, storedRaw)
	if err != nil || stored == nil || stored.Leaf == nil ||
		stored.AccountID != result.AccountID ||
		stored.OrderID != result.OrderID ||
		!bytes.Equal(stored.Leaf.Raw, certificate.Leaf.Raw) ||
		len(stored.Intermediates) != len(certificate.Intermediates) {
		return errors.New("external published certificate differs")
	}
	for index, intermediate := range stored.Intermediates {
		if !bytes.Equal(intermediate.Raw,
			certificate.Intermediates[index].Raw) {
			return errors.New("external published chain differs")
		}
	}
	indexRaw, err := getter.GetBounded(certBySerialTable,
		[]byte(result.Serial), classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	var index dbSerial
	if json.Unmarshal(indexRaw, &index) != nil ||
		index.Serial != result.Serial ||
		index.CertificateID != certificate.ID {
		return errors.New("external published serial differs")
	}
	return nil
}

// PublishClassicExternalSignedResult never invokes the provider. It accepts
// an inactive account as a historical fact only after the earlier one-shot
// claim and a complete exact CA receipt for its result.
func (db *DB) PublishClassicExternalSignedResult(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return nil, errors.New("external publication unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, errors.New("external publication requires v3 orders")
	}
	getter := db.db.(boundedPointGetter)
	intent, intentRaw, err := db.readClassicExternalIntent(orderID)
	if err != nil {
		return nil, err
	}
	record, resultRaw, err := db.readClassicExternalResult(orderID)
	if err != nil {
		return nil, err
	}
	result := classicExternalRecoveredView(intent, record)
	startRaw, err := db.readClassicExternalStart(orderID)
	var start classicExternalStartRecord
	resultDigest := sha256.Sum256(resultRaw)
	if err != nil || json.Unmarshal(startRaw, &start) != nil ||
		start.IntentDigest != result.IntentDigest ||
		!start.ResultBoundToClaim ||
		!start.ProfileValidated ||
		start.ApprovedDigest == [32]byte{} ||
		start.ResultDigest != hex.EncodeToString(resultDigest[:]) {
		return nil, errors.New("external result lacks signing claim proof")
	}
	registry, leaf, attribution, err := db.readClassicExternalCAReceipt(
		result, getter)
	if err != nil {
		return nil, err
	}
	certificate, err := classicExternalCertificateFromResult(result)
	if err != nil {
		return nil, err
	}
	order, err := db.loadOrderV3(ctx, orderID)
	if err != nil || order == nil ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.MTC != nil || order.PoP != nil {
		return nil, errors.New("external order differs from intent")
	}
	public, err := dbOrderToACME(order)
	if err != nil ||
		acme.ValidateClassicExternalIssuedOrder(public, result) != nil {
		return nil, errors.New("external leaf differs from order")
	}
	if order.Status == acme.StatusValid {
		if err := db.verifyPublishedClassicExternalResult(order,
			result, certificate, getter); err != nil {
			return nil, err
		}
		return dbOrderToACME(order)
	}
	if order.Status != acme.StatusProcessing &&
		order.Status != acme.StatusInvalid || order.CertificateID != "" {
		return nil, errors.New("external order is not processing")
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
		return nil, errors.New("external account identity changed")
	}
	operationKey := classicExternalOperationKey(intent.OperationID)
	operationRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		operationKey, maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(operationRaw, []byte(orderID)) {
		return nil, errors.New("external operation reservation differs")
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(result.Serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 3 || serial.OrderID != orderID ||
		serial.Serial != result.Serial ||
		serial.IssuerFingerprint != result.IssuerFingerprint {
		return nil, errors.New("external serial reservation differs")
	}
	certRecord, actualSerial, err := certificateRecord(certificate)
	if err != nil || actualSerial != result.Serial {
		return nil, errors.New("external ACME certificate differs")
	}
	certRaw, err := json.Marshal(certRecord)
	if err != nil || len(certRaw) > maxClassicSQLCertificateRecordBytes {
		return nil, errors.New("external ACME certificate exceeds limit")
	}
	serialIndex, err := json.Marshal(&dbSerial{
		Serial: result.Serial, CertificateID: certificate.ID,
	})
	if err != nil || len(serialIndex) > classicOwnerRecordLimit {
		return nil, errors.New("external serial index exceeds limit")
	}
	next := order.clone()
	next.Status = acme.StatusValid
	next.Error = nil
	next.CertificateID = certificate.ID
	if order.Status == acme.StatusInvalid {
		next.terminalAt = nil
		next.retainUntil = nil
	}
	if err := db.setOrderV3RetentionFromCertificateWithContext(ctx,
		next, certificate); err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	if err := db.transitionOrderV3HistoricalExternalTx(tx, order, next); err != nil {
		return nil, err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(intent.AccountID), accountRaw)
	tx.Cmp(classicFinalizationTable, []byte(orderID), intentRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(orderID), startRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(orderID), resultRaw)
	tx.Cmp(classicFinalizationSerialTable, operationKey, operationRaw)
	tx.Cmp(classicFinalizationSerialTable, []byte(result.Serial), serialRaw)
	tx.Cmp(classicExternalCARegistryTable, []byte(result.Serial), registry)
	tx.Cmp(classicSQLCALeafTable, []byte(result.Serial), leaf)
	tx.Cmp(classicSQLCADataTable, []byte(result.Serial), attribution)
	tx.Cmp(certTable, []byte(certificate.ID), nil)
	tx.Cmp(certBySerialTable, []byte(result.Serial), nil)
	tx.Set(certTable, []byte(certificate.ID), certRaw)
	tx.Set(certBySerialTable, []byte(result.Serial), serialIndex)
	if err := db.db.Update(tx); err != nil {
		current, readErr := db.loadOrderV3(ctx, orderID)
		if readErr == nil && current != nil &&
			db.verifyPublishedClassicExternalResult(current,
				result, certificate, getter) == nil {
			return dbOrderToACME(current)
		}
		return nil, fmt.Errorf("external publication effect is uncertain: %w", err)
	}
	return dbOrderToACME(next)
}
