// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

type classicExternalResultRecord struct {
	Version             int      `json:"version"`
	OrderID             string   `json:"orderId"`
	AccountID           string   `json:"accountId"`
	ProvisionerID       string   `json:"provisionerId"`
	OperationID         string   `json:"operationId"`
	CSRHash             [32]byte `json:"csrHash"`
	IntentDigest        [32]byte `json:"intentDigest"`
	Serial              string   `json:"serial"`
	IssuerFingerprint   [32]byte `json:"issuerFingerprint"`
	ChainDER            [][]byte `json:"chainDer"`
	CertificateDataJSON []byte   `json:"certificateDataJson"`
}

func classicExternalRecoveredView(intent classicExternalIntentRecord,
	record classicExternalResultRecord,
) acme.ClassicExternalRecoveredResult {
	return acme.ClassicExternalRecoveredResult{
		ClassicExternalSignedResult: acme.ClassicExternalSignedResult{
			OrderID: record.OrderID, AccountID: record.AccountID,
			ProvisionerID: record.ProvisionerID,
			OperationID:   record.OperationID,
			CSRHash:       record.CSRHash, IntentDigest: record.IntentDigest,
			ChainDER:            record.ChainDER,
			CertificateDataJSON: record.CertificateDataJSON,
		},
		CSRDER: intent.CSRDER, TrustedRoots: intent.TrustedRoots,
		Serial: record.Serial, IssuerFingerprint: record.IssuerFingerprint,
	}
}

func (db *DB) readClassicExternalResult(orderID string) (
	classicExternalResultRecord, []byte, error,
) {
	var record classicExternalResultRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return record, nil, errors.New("bounded external reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationResultTable,
		[]byte(orderID), maxClassicSQLResultRecordBytes)
	if err != nil {
		return record, nil, err
	}
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		record.Version != 3 || record.OrderID != orderID {
		return classicExternalResultRecord{}, nil,
			errors.New("external result is invalid")
	}
	intent, intentRaw, err := db.readClassicExternalIntent(orderID)
	if err != nil || record.AccountID != intent.AccountID ||
		record.ProvisionerID != intent.ProvisionerID ||
		record.OperationID != intent.OperationID ||
		record.CSRHash != intent.CSRHash ||
		record.IntentDigest != sha256.Sum256(intentRaw) {
		return classicExternalResultRecord{}, nil,
			errors.New("external result differs from intent")
	}
	recovered := classicExternalRecoveredView(intent, record)
	serial, issuer, err := acme.InspectClassicExternalResult(recovered)
	if err != nil || serial != record.Serial ||
		issuer != record.IssuerFingerprint {
		return classicExternalResultRecord{}, nil,
			errors.New("external result fails certificate validation")
	}
	return record, raw, nil
}

func classicExternalResultWire(input acme.ClassicExternalSignedResult,
	intent classicExternalIntentRecord, intentRaw []byte,
) (classicExternalResultRecord, []byte, error) {
	var empty classicExternalResultRecord
	if input.OrderID != intent.OrderID ||
		input.AccountID != intent.AccountID ||
		input.ProvisionerID != intent.ProvisionerID ||
		input.OperationID != intent.OperationID ||
		input.CSRHash != intent.CSRHash ||
		input.IntentDigest != sha256.Sum256(intentRaw) {
		return empty, nil, errors.New("external signed result differs from intent")
	}
	chain := append([][]byte(nil), input.ChainDER...)
	for index, der := range chain {
		chain[index] = bytes.Clone(der)
	}
	recovered := acme.ClassicExternalRecoveredResult{
		ClassicExternalSignedResult: acme.ClassicExternalSignedResult{
			OrderID: input.OrderID, AccountID: input.AccountID,
			ProvisionerID: input.ProvisionerID,
			OperationID:   input.OperationID,
			CSRHash:       input.CSRHash, IntentDigest: input.IntentDigest,
			ChainDER:            chain,
			CertificateDataJSON: bytes.Clone(input.CertificateDataJSON),
		},
		CSRDER: intent.CSRDER, TrustedRoots: intent.TrustedRoots,
	}
	serial, issuer, err := acme.InspectClassicExternalResult(recovered)
	if err != nil {
		return empty, nil, err
	}
	record := classicExternalResultRecord{
		Version: 3, OrderID: input.OrderID,
		AccountID: input.AccountID, ProvisionerID: input.ProvisionerID,
		OperationID: input.OperationID,
		CSRHash:     input.CSRHash, IntentDigest: input.IntentDigest,
		Serial: serial, IssuerFingerprint: issuer,
		ChainDER:            chain,
		CertificateDataJSON: bytes.Clone(input.CertificateDataJSON),
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLResultRecordBytes {
		return empty, nil, errors.New("external result exceeds storage limit")
	}
	return record, wire, nil
}

// RecordClassicExternalSignedResult persists exactly one provider response
// after the one-use claim. It also reserves the observed serial atomically.
// A divergent response cannot replace an earlier result.
func (db *DB) RecordClassicExternalSignedResult(ctx context.Context,
	input acme.ClassicExternalSignedResult,
) (acme.ClassicExternalRecoveredResult, error) {
	var empty acme.ClassicExternalRecoveredResult
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(input.OrderID) {
		return empty, errors.New("external result unavailable")
	}
	intent, intentRaw, err := db.readClassicExternalIntent(input.OrderID)
	if err != nil {
		return empty, err
	}
	rawResponse, err := db.RecordClassicExternalResponse(ctx, input)
	if err != nil {
		return empty, err
	}
	record, wire, err := classicExternalResultWire(input, intent, intentRaw)
	if err != nil {
		return empty, err
	}
	startRaw, err := db.readClassicExternalStart(input.OrderID)
	var start classicExternalStartRecord
	if err != nil || json.Unmarshal(startRaw, &start) != nil ||
		start.IntentDigest != input.IntentDigest {
		return empty, errors.New("external signing claim differs")
	}
	if _, prior, readErr := db.readClassicExternalResult(input.OrderID); readErr == nil {
		if !bytes.Equal(prior, wire) {
			return empty, errors.New("external result already differs")
		}
		if err := db.bindClassicExternalResultToClaim(ctx,
			intent, intentRaw, prior); err != nil {
			return empty, err
		}
		return db.GetClassicExternalSignedResult(ctx, input.OrderID)
	} else if rawResponse == nil {
		return empty, readErr
	} else {
		current, rawErr := db.readClassicExternalRawResult(input.OrderID)
		if rawErr != nil || !bytes.Equal(current, rawResponse) {
			return empty, errors.New("external raw response changed")
		}
	}
	getter := db.db.(boundedPointGetter)
	operationKey := classicExternalOperationKey(intent.OperationID)
	operationRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		operationKey, maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(operationRaw, []byte(intent.OrderID)) {
		return empty, errors.New("external operation reservation differs")
	}
	serialRaw, err := json.Marshal(classicSQLSerialRecord{
		Version: 3, OrderID: record.OrderID,
		IssuerFingerprint: record.IssuerFingerprint,
		Serial:            record.Serial,
	})
	if err != nil || len(serialRaw) > classicOwnerRecordLimit {
		return empty, errors.New("external serial record exceeds limit")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(classicFinalizationTable, []byte(intent.OrderID), intentRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(intent.OrderID), startRaw)
	tx.Cmp(classicFinalizationSerialTable, operationKey, operationRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(intent.OrderID),
		rawResponse)
	tx.Cmp(classicFinalizationSerialTable, []byte(record.Serial), nil)
	tx.Cmp(certBySerialTable, []byte(record.Serial), nil)
	tx.Set(classicFinalizationResultTable, []byte(intent.OrderID), wire)
	tx.Set(classicFinalizationSerialTable,
		[]byte(record.Serial), serialRaw)
	if err := db.db.Update(tx); err != nil {
		_, actual, readErr := db.readClassicExternalResult(input.OrderID)
		if readErr != nil || !bytes.Equal(actual, wire) {
			return empty, fmt.Errorf("external result effect is uncertain: %w", err)
		}
	}
	if err := db.bindClassicExternalResultToClaim(ctx,
		intent, intentRaw, wire); err != nil {
		return empty, err
	}
	return db.GetClassicExternalSignedResult(ctx, input.OrderID)
}

// bindClassicExternalResultToClaim records that the exact verified result
// follows the one-use signing claim. The claim, not result arrival, was
// authorized before the SQL deadline.
func (db *DB) bindClassicExternalResultToClaim(ctx context.Context,
	intent classicExternalIntentRecord, intentRaw, resultRaw []byte,
) error {
	startRaw, err := db.readClassicExternalStart(intent.OrderID)
	if err != nil {
		return err
	}
	var start classicExternalStartRecord
	if json.Unmarshal(startRaw, &start) != nil ||
		start.IntentDigest != sha256.Sum256(intentRaw) {
		return errors.New("external signing claim is invalid")
	}
	digest := sha256.Sum256(resultRaw)
	expected := hex.EncodeToString(digest[:])
	if start.ResultBoundToClaim {
		if start.ResultDigest == expected {
			return nil
		}
		return errors.New("external result proof differs")
	}
	order, err := db.loadOrderV3(ctx, intent.OrderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing &&
			order.Status != acme.StatusInvalid ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID {
		return errors.New("external result order differs from signing claim")
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	start.ResultBoundToClaim = true
	start.ResultDigest = expected
	next, err := json.Marshal(start)
	if err != nil || len(next) > maxClassicExternalStartRecordBytes {
		return errors.New("external result proof exceeds limit")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(classicFinalizationTable, []byte(order.ID), intentRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(order.ID), startRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(order.ID), resultRaw)
	tx.Set(classicFinalizationStartedTable, []byte(order.ID), next)
	if err := db.db.Update(tx); err != nil {
		actual, readErr := db.readClassicExternalStart(order.ID)
		if readErr == nil && bytes.Equal(actual, next) {
			return nil
		}
		return fmt.Errorf("external result proof effect is uncertain: %w", err)
	}
	return nil
}

func (db *DB) GetClassicExternalSignedResult(ctx context.Context,
	orderID string,
) (acme.ClassicExternalRecoveredResult, error) {
	var empty acme.ClassicExternalRecoveredResult
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return empty, errors.New("external result lookup unavailable")
	}
	intent, _, err := db.readClassicExternalIntent(orderID)
	if err != nil {
		return empty, err
	}
	record, _, err := db.readClassicExternalResult(orderID)
	if err != nil {
		return empty, err
	}
	startRaw, err := db.readClassicExternalStart(orderID)
	var start classicExternalStartRecord
	if err != nil || json.Unmarshal(startRaw, &start) != nil ||
		start.IntentDigest != record.IntentDigest {
		return empty, errors.New("external signing claim differs")
	}
	recovered := classicExternalRecoveredView(intent, record)
	recovered.CSRDER = bytes.Clone(recovered.CSRDER)
	for index, der := range recovered.TrustedRoots {
		recovered.TrustedRoots[index] = bytes.Clone(der)
	}
	for index, der := range recovered.ChainDER {
		recovered.ChainDER[index] = bytes.Clone(der)
	}
	recovered.CertificateDataJSON = bytes.Clone(recovered.CertificateDataJSON)
	return recovered, nil
}
