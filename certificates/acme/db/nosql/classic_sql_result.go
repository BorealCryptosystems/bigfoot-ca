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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

const maxClassicSQLResultRecordBytes = 1 << 20
const maxClassicSQLResultAttributionBytes = 4 << 10
const classicSQLClaimResultVersion = 3

// A valid transport chain contributes at most this base64 size plus one
// four-byte rounding allowance per certificate. The 64 KiB remainder covers
// the bounded attribution, three escaped 255-byte identities, hashes, serial,
// field names and separators. It is intentionally larger than their maximum.
const maxClassicSQLResultEncodedUpperBound = 4*((composite.MaxTransportChainDERBytes+2)/3) +
	4*composite.MaxTransportCertificates +
	4*((maxClassicSQLResultAttributionBytes+2)/3) + 64<<10

var _ [maxClassicSQLResultRecordBytes - maxClassicSQLResultEncodedUpperBound]byte

type classicSQLResultRecord struct {
	Version             int      `json:"version"`
	OrderID             string   `json:"orderId"`
	AccountID           string   `json:"accountId"`
	ProvisionerID       string   `json:"provisionerId"`
	CSRHash             [32]byte `json:"csrHash"`
	IssuerFingerprint   [32]byte `json:"issuerFingerprint"`
	Serial              string   `json:"serial"`
	IntentDigest        [32]byte `json:"intentDigest"`
	ChainDER            [][]byte `json:"chainDer"`
	CertificateDataJSON []byte   `json:"certificateDataJson"`
}

func (db *DB) readClassicSQLIntent(orderID string) (
	classicSQLIntentRecord, []byte, error,
) {
	var intent classicSQLIntentRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return intent, nil, errors.New("classic SQL bounded reads are unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationTable,
		[]byte(orderID), maxClassicSQLIntentRecordBytes)
	if err != nil {
		return intent, nil, fmt.Errorf("classic SQL intent is unavailable: %w", err)
	}
	if canonicalClassicSQLRecord(raw, &intent) != nil ||
		intent.OrderID != orderID || !validateClassicSQLIntentRecord(intent) {
		return classicSQLIntentRecord{}, nil,
			errors.New("classic SQL intent is invalid or historical")
	}
	return intent, raw, nil
}

func (db *DB) readClassicSQLResult(orderID string) (
	classicSQLResultRecord, []byte, error,
) {
	var result classicSQLResultRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return result, nil, errors.New("classic SQL bounded reads are unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationResultTable,
		[]byte(orderID), maxClassicSQLResultRecordBytes)
	if err != nil {
		return result, nil, fmt.Errorf("classic SQL result is unavailable: %w", err)
	}
	if canonicalClassicSQLRecord(raw, &result) != nil ||
		result.Version != classicSQLClaimResultVersion ||
		result.OrderID != orderID ||
		result.AccountID == "" || result.ProvisionerID == "" ||
		result.CSRHash == [32]byte{} ||
		result.IssuerFingerprint == [32]byte{} ||
		result.IntentDigest == [32]byte{} ||
		!reservedClassicSQLSerial(result.Serial) {
		return classicSQLResultRecord{}, nil,
			errors.New("classic SQL result is invalid")
	}
	intent, intentRaw, err := db.readClassicSQLIntent(orderID)
	if err != nil || result.AccountID != intent.AccountID ||
		result.ProvisionerID != intent.ProvisionerID ||
		result.CSRHash != intent.CSRHash ||
		result.IssuerFingerprint != intent.IssuerFingerprint ||
		result.Serial != intent.Serial ||
		result.IntentDigest != sha256.Sum256(intentRaw) {
		return classicSQLResultRecord{}, nil,
			errors.New("classic SQL result differs from its intent")
	}
	startRaw, err := db.readClassicSQLStart(orderID)
	var started classicSQLStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != result.IntentDigest {
		return classicSQLResultRecord{}, nil,
			errors.New("classic SQL result lacks its durable signing claim")
	}
	recovered, err := classicSQLRecoveredView(intent, result)
	if err != nil || acme.ValidateClassicSQLRecoveredResult(recovered) != nil {
		return classicSQLResultRecord{}, nil,
			errors.New("classic SQL result fails bundle validation")
	}
	return result, raw, nil
}

func classicSQLRecoveredView(intent classicSQLIntentRecord,
	result classicSQLResultRecord,
) (acme.ClassicSQLRecoveredResult, error) {
	var csr acme.ClassicSQLCSR
	switch intent.CSRKind {
	case "x509":
		csr = acme.ClassicX509CSR{DER: intent.CSRDER}
	case "mixed":
		csr = acme.ClassicMixedCSR{DER: bytes.Clone(intent.CSRDER)}
	case "composite":
		profile, parseErr := composite.ProfileFromName(intent.Profile)
		if parseErr != nil {
			return acme.ClassicSQLRecoveredResult{},
				errors.New("classic SQL composite profile is invalid")
		}
		csr = acme.ClassicCompositeCSR{DER: intent.CSRDER, Profile: profile}
	default:
		return acme.ClassicSQLRecoveredResult{},
			errors.New("classic SQL CSR type is unsupported")
	}
	return acme.ClassicSQLRecoveredResult{
		OrderID:             result.OrderID,
		AccountID:           result.AccountID,
		ProvisionerID:       result.ProvisionerID,
		CSR:                 csr,
		CSRHash:             result.CSRHash,
		IssuerFingerprint:   result.IssuerFingerprint,
		Serial:              result.Serial,
		IntentDigest:        result.IntentDigest,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	}, nil
}

func classicSQLResultWire(input acme.ClassicSQLSignedResult,
	intent classicSQLIntentRecord, intentRaw []byte,
) ([]byte, error) {
	if input.OrderID != intent.OrderID ||
		input.AccountID != intent.AccountID ||
		input.ProvisionerID != intent.ProvisionerID ||
		input.CSRHash != intent.CSRHash ||
		input.IssuerFingerprint != intent.IssuerFingerprint ||
		input.Serial != intent.Serial ||
		input.Owner.ID != intent.OwnerID ||
		input.Owner.Generation != intent.OwnerGeneration ||
		sha256.Sum256(input.Owner.Nonce[:]) != intent.OwnerTokenHash ||
		input.IntentDigest != sha256.Sum256(intentRaw) {
		return nil, errors.New("classic SQL signed result differs from intent")
	}
	record := classicSQLResultRecord{
		Version:             classicSQLClaimResultVersion,
		OrderID:             intent.OrderID,
		AccountID:           intent.AccountID,
		ProvisionerID:       intent.ProvisionerID,
		CSRHash:             intent.CSRHash,
		IssuerFingerprint:   intent.IssuerFingerprint,
		Serial:              intent.Serial,
		IntentDigest:        input.IntentDigest,
		ChainDER:            input.ChainDER,
		CertificateDataJSON: input.CertificateDataJSON,
	}
	recovered, err := classicSQLRecoveredView(intent, record)
	if err != nil || acme.ValidateClassicSQLRecoveredResult(recovered) != nil {
		return nil, errors.New("classic SQL signed result fails bundle validation")
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLResultRecordBytes {
		return nil, errors.New("classic SQL signed result exceeds storage limit")
	}
	return wire, nil
}

// RecordClassicSignedResult durably registers the exact signed chain before
// the CA store is touched. A different result for one intent is always refused.
func (db *DB) RecordClassicSignedResult(ctx context.Context,
	input acme.ClassicSQLSignedResult,
) error {
	if !validClassicSQLContext(db, ctx) || input.OrderID == "" ||
		len(input.OrderID) > 255 {
		return errors.New("classic SQL signed result is unavailable")
	}
	intent, intentRaw, err := db.readClassicSQLIntent(input.OrderID)
	if err != nil {
		return err
	}
	activeV3, err := db.orderV3Active()
	if err != nil || !activeV3 {
		return errors.New("classic SQL result requires the v3 order schema")
	}
	startRaw, err := db.readClassicSQLStart(input.OrderID)
	var started classicSQLStartRecord
	if err != nil || json.Unmarshal(startRaw, &started) != nil ||
		started.IntentDigest != input.IntentDigest {
		return errors.New("classic SQL signing start differs from result")
	}
	if _, existingRaw, err := db.readClassicSQLResult(input.OrderID); err == nil {
		expected, wireErr := classicSQLResultWire(input, intent, intentRaw)
		if wireErr == nil && bytes.Equal(existingRaw, expected) {
			return nil
		}
		return errors.New("classic SQL result is already different")
	} else if !database.IsErrNotFound(err) {
		return err
	}
	order, err := db.loadOrderV3(ctx, input.OrderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing ||
		order.AccountID != input.AccountID ||
		order.ProvisionerID != input.ProvisionerID ||
		order.CertificateID != "" {
		return errors.New("classic SQL result order differs from intent")
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	state, stateRaw, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" || state.OwnerCount == 0 {
		return errors.New("classic SQL result is blocked by maintenance")
	}
	_, ownerRaw, err := db.checkedClassicSQLOwner(input.Owner)
	if err != nil {
		return err
	}
	serialRaw, err := db.db.(boundedPointGetter).GetBounded(
		classicFinalizationSerialTable, []byte(intent.Serial),
		classicOwnerRecordLimit)
	if err != nil {
		return errors.New("classic SQL serial reservation is unavailable")
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != intent.OrderID ||
		serial.Serial != intent.Serial ||
		serial.IssuerFingerprint != intent.IssuerFingerprint {
		return errors.New("classic SQL serial reservation differs from intent")
	}
	wire, err := classicSQLResultWire(input, intent, intentRaw)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, stateRaw)
	tx.Cmp(classicFinalizationOwnerTable,
		[]byte(intent.OwnerID), ownerRaw)
	tx.Cmp(classicFinalizationTable, []byte(intent.OrderID), intentRaw)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(classicFinalizationStartedTable,
		[]byte(intent.OrderID), startRaw)
	tx.Cmp(classicFinalizationSerialTable,
		[]byte(intent.Serial), serialRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(intent.OrderID), nil)
	tx.Set(classicFinalizationResultTable, []byte(intent.OrderID), wire)
	if err := db.db.Update(tx); err != nil {
		stored, _, readErr := db.readClassicSQLResult(input.OrderID)
		if readErr == nil {
			actual, marshalErr := json.Marshal(stored)
			if marshalErr == nil && bytes.Equal(actual, wire) {
				return nil
			}
		}
		return fmt.Errorf("classic SQL result commit is uncertain: %w", err)
	}
	return nil
}

// GetClassicSignedResult returns only a result whose stored bytes, signed CSR
// and immutable intent agree. It never interprets an absent result as proof
// that the native signer did not issue a certificate.
func (db *DB) GetClassicSignedResult(ctx context.Context,
	orderID string,
) (acme.ClassicSQLRecoveredResult, error) {
	var recovered acme.ClassicSQLRecoveredResult
	if !validClassicSQLContext(db, ctx) || orderID == "" ||
		len(orderID) > 255 {
		return recovered, errors.New("classic SQL result lookup is unavailable")
	}
	intent, _, err := db.readClassicSQLIntent(orderID)
	if err != nil {
		return recovered, err
	}
	result, _, err := db.readClassicSQLResult(orderID)
	if err != nil {
		return recovered, err
	}
	recovered, err = classicSQLRecoveredView(intent, result)
	if err != nil {
		return acme.ClassicSQLRecoveredResult{}, err
	}
	switch csr := recovered.CSR.(type) {
	case acme.ClassicX509CSR:
		recovered.CSR = acme.ClassicX509CSR{DER: bytes.Clone(csr.DER)}
	case acme.ClassicMixedCSR:
		recovered.CSR = acme.ClassicMixedCSR{DER: bytes.Clone(csr.DER)}
	case acme.ClassicCompositeCSR:
		recovered.CSR = acme.ClassicCompositeCSR{
			DER: bytes.Clone(csr.DER), Profile: csr.Profile,
		}
	}
	for index, der := range recovered.ChainDER {
		recovered.ChainDER[index] = bytes.Clone(der)
	}
	recovered.CertificateDataJSON = bytes.Clone(recovered.CertificateDataJSON)
	return recovered, nil
}
