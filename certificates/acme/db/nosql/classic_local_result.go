// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

// Local results retain the expiry decision made when the one-use signing
// effect completed. SQL claim results have a separate wire format and version.
type classicLocalResultRecord struct {
	Version               int      `json:"version"`
	OrderID               string   `json:"orderId"`
	AccountID             string   `json:"accountId"`
	ProvisionerID         string   `json:"provisionerId"`
	CSRHash               [32]byte `json:"csrHash"`
	IssuerFingerprint     [32]byte `json:"issuerFingerprint"`
	Serial                string   `json:"serial"`
	IntentDigest          [32]byte `json:"intentDigest"`
	ChainDER              [][]byte `json:"chainDer"`
	CertificateDataJSON   []byte   `json:"certificateDataJson"`
	CompletedBeforeExpiry bool     `json:"completedBeforeExpiry"`
}

func classicLocalCSR(intent classicLocalIntentRecord) (acme.ClassicSQLCSR, error) {
	var csr acme.ClassicSQLCSR
	switch intent.CSRKind {
	case "x509":
		csr = acme.ClassicX509CSR{DER: bytes.Clone(intent.CSRDER)}
	case "routed":
		if intent.Assignment == nil {
			return nil, errors.New("routed recovery lacks issuer assignment")
		}
		csr = acme.RoutedSignatureCSR{DER: bytes.Clone(intent.CSRDER)}
	case "mixed":
		csr = acme.ClassicMixedCSR{DER: bytes.Clone(intent.CSRDER)}
	case "composite":
		profile, err := composite.ProfileFromName(intent.Profile)
		if err != nil {
			return nil, err
		}
		csr = acme.ClassicCompositeCSR{
			DER: bytes.Clone(intent.CSRDER), Profile: profile,
		}
	default:
		return nil, errors.New("invalid local CSR kind")
	}
	return csr, nil
}

func classicLocalRecoveredView(intent classicLocalIntentRecord,
	result classicLocalResultRecord,
) (acme.ClassicLocalRecoveredResult, error) {
	csr, err := classicLocalCSR(intent)
	if err != nil {
		return acme.ClassicLocalRecoveredResult{}, err
	}
	return acme.ClassicLocalRecoveredResult{
		Assignment: intent.Assignment,
		OrderID:    result.OrderID, AccountID: result.AccountID,
		ProvisionerID: result.ProvisionerID, CSR: csr,
		CSRHash:           result.CSRHash,
		IssuerFingerprint: result.IssuerFingerprint,
		Serial:            result.Serial, IntentDigest: result.IntentDigest,
		ChainDER:              result.ChainDER,
		CertificateDataJSON:   result.CertificateDataJSON,
		CompletedBeforeExpiry: result.CompletedBeforeExpiry,
	}, nil
}

func (db *DB) readClassicLocalResult(orderID string) (
	classicLocalResultRecord, []byte, error,
) {
	var result classicLocalResultRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return result, nil, errors.New("bounded local reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationResultTable,
		[]byte(orderID), maxClassicSQLResultRecordBytes)
	if err != nil {
		return result, nil, err
	}
	if canonicalClassicSQLRecord(raw, &result) != nil ||
		result.Version != 2 || result.OrderID != orderID ||
		result.CSRHash == [32]byte{} ||
		result.IssuerFingerprint == [32]byte{} ||
		result.IntentDigest == [32]byte{} ||
		!acme.ValidClassicSQLSerial(result.Serial) {
		return classicLocalResultRecord{}, nil, errors.New("invalid local result")
	}
	intent, intentRaw, err := db.readClassicLocalIntent(orderID)
	if err != nil || result.AccountID != intent.AccountID ||
		result.ProvisionerID != intent.ProvisionerID ||
		result.CSRHash != intent.CSRHash ||
		result.IssuerFingerprint != intent.IssuerFingerprint ||
		result.Serial != intent.Serial ||
		intent.Assignment != nil && !bytes.Equal(result.CertificateDataJSON, intent.CertificateDataJSON) ||
		result.IntentDigest != sha256.Sum256(intentRaw) {
		return classicLocalResultRecord{}, nil, errors.New("local result differs from intent")
	}
	recovered, err := classicLocalRecoveredView(intent, result)
	if err != nil || acme.ValidateClassicSQLRecoveredResult(
		acme.ClassicLocalValidationView(recovered)) != nil {
		return classicLocalResultRecord{}, nil, errors.New("local result fails certificate validation")
	}
	return result, raw, nil
}

func classicLocalResultWire(input acme.ClassicLocalSignedResult,
	intent classicLocalIntentRecord, intentRaw []byte,
	completedBeforeExpiry bool,
) ([]byte, error) {
	if input.OrderID != intent.OrderID ||
		input.AccountID != intent.AccountID ||
		input.ProvisionerID != intent.ProvisionerID ||
		input.CSRHash != intent.CSRHash ||
		input.IssuerFingerprint != intent.IssuerFingerprint ||
		input.Serial != intent.Serial ||
		intent.Assignment != nil && !bytes.Equal(input.CertificateDataJSON, intent.CertificateDataJSON) ||
		input.IntentDigest != sha256.Sum256(intentRaw) {
		return nil, errors.New("local signed result differs from intent")
	}
	record := classicLocalResultRecord{
		Version: 2, OrderID: input.OrderID,
		CompletedBeforeExpiry: completedBeforeExpiry,
		AccountID:             input.AccountID, ProvisionerID: input.ProvisionerID,
		CSRHash:           input.CSRHash,
		IssuerFingerprint: input.IssuerFingerprint,
		Serial:            input.Serial, IntentDigest: input.IntentDigest,
		ChainDER:            append([][]byte(nil), input.ChainDER...),
		CertificateDataJSON: bytes.Clone(input.CertificateDataJSON),
	}
	for index, der := range record.ChainDER {
		record.ChainDER[index] = bytes.Clone(der)
	}
	recovered, err := classicLocalRecoveredView(intent, record)
	if err != nil || acme.ValidateClassicSQLRecoveredResult(
		acme.ClassicLocalValidationView(recovered)) != nil {
		return nil, errors.New("local signed result fails certificate validation")
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLResultRecordBytes {
		return nil, errors.New("local signed result exceeds limit")
	}
	return wire, nil
}

// RecordClassicLocalSignedResult durably stores the exact certificate after
// the one-use signing start. A different result for the same intent is refused.
func (db *DB) RecordClassicLocalSignedResult(ctx context.Context,
	input acme.ClassicLocalSignedResult,
) error {
	if !validClassicLocalContext(db, ctx) ||
		!validAccountOrderID(input.OrderID) {
		return errors.New("local signed result unavailable")
	}
	intent, intentRaw, err := db.readClassicLocalIntent(input.OrderID)
	if err != nil {
		return err
	}
	startRaw, err := db.readClassicLocalStart(input.OrderID)
	var started classicLocalStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != input.IntentDigest {
		return errors.New("local signing start differs from result")
	}
	if previous, prior, readErr := db.readClassicLocalResult(input.OrderID); readErr == nil {
		expected, wireErr := classicLocalResultWire(input, intent, intentRaw,
			previous.CompletedBeforeExpiry)
		if wireErr == nil && bytes.Equal(prior, expected) {
			return nil
		}
		return errors.New("local signed result already differs")
	} else if !database.IsErrNotFound(readErr) {
		return readErr
	}
	order, err := db.loadOrderV3(ctx, input.OrderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing ||
		order.AccountID != input.AccountID ||
		!reflect.DeepEqual(order.Assignment, intent.Assignment) ||
		order.ProvisionerID != input.ProvisionerID ||
		order.CertificateID != "" {
		return errors.New("local result order differs from intent")
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	getter := db.db.(boundedPointGetter)
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(intent.Serial), classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != intent.OrderID ||
		serial.Serial != intent.Serial ||
		serial.IssuerFingerprint != intent.IssuerFingerprint {
		return errors.New("local serial reservation differs")
	}
	completed := clock.Now()
	if intent.Assignment != nil {
		completed, err = input.RegistryResult.ResultTime(authority.ACMEOrderBinding{
			Assignment:          *intent.Assignment,
			OrderID:             intent.OrderID,
			AccountID:           intent.AccountID,
			ProvisionerID:       intent.ProvisionerID,
			InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON),
		}, intent.CSRHash, intent.IssuerFingerprint, intent.Serial, input.ChainDER)
		if err != nil {
			return errors.New("bound result lacks verified completion time")
		}
	} else if input.RegistryResult != nil {
		return errors.New("unbound result cannot use a registry observation")
	}
	wire, err := classicLocalResultWire(input, intent, intentRaw,
		completed.Before(order.ExpiresAt))
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(classicFinalizationTable, []byte(intent.OrderID), intentRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(intent.OrderID), startRaw)
	tx.Cmp(classicFinalizationSerialTable, []byte(intent.Serial), serialRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(intent.OrderID), nil)
	tx.Set(classicFinalizationResultTable, []byte(intent.OrderID), wire)
	if err := db.updateClassicJournal(ctx, tx, intent.Assignment); err != nil {
		_, actual, readErr := db.readClassicLocalResult(input.OrderID)
		if readErr == nil && bytes.Equal(actual, wire) {
			return nil
		}
		return fmt.Errorf("local result commit is uncertain: %w", err)
	}
	return nil
}

// GetClassicLocalSignedResult never treats a missing result as proof that the
// signer had no effect. Recovery may use it only to verify the exact chain.
func (db *DB) GetClassicLocalSignedResult(ctx context.Context,
	orderID string,
) (acme.ClassicLocalRecoveredResult, error) {
	if !validClassicLocalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return acme.ClassicLocalRecoveredResult{}, errors.New("local result unavailable")
	}
	intent, _, err := db.readClassicLocalIntent(orderID)
	if err != nil {
		return acme.ClassicLocalRecoveredResult{}, err
	}
	result, _, err := db.readClassicLocalResult(orderID)
	if err != nil {
		return acme.ClassicLocalRecoveredResult{}, err
	}
	startRaw, err := db.readClassicLocalStart(orderID)
	var started classicLocalStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != result.IntentDigest {
		return acme.ClassicLocalRecoveredResult{},
			errors.New("local signing start differs from result")
	}
	recovered, err := classicLocalRecoveredView(intent, result)
	if err != nil {
		return acme.ClassicLocalRecoveredResult{}, err
	}
	for index, der := range recovered.ChainDER {
		recovered.ChainDER[index] = bytes.Clone(der)
	}
	recovered.CertificateDataJSON = bytes.Clone(recovered.CertificateDataJSON)
	return recovered, nil
}
