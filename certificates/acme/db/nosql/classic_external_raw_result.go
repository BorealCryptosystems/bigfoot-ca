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
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxClassicExternalResponseDataBytes = 4 << 10

// A raw response occupies the same result slot and the same precharged quota
// as the verified result. Version four cannot be published as a certificate.
type classicExternalRawResult struct {
	Version             int      `json:"version"`
	OrderID             string   `json:"orderId"`
	AccountID           string   `json:"accountId"`
	ProvisionerID       string   `json:"provisionerId"`
	OperationID         string   `json:"operationId"`
	CSRHash             [32]byte `json:"csrHash"`
	IntentDigest        [32]byte `json:"intentDigest"`
	ChainDER            [][]byte `json:"chainDer"`
	CertificateDataJSON []byte   `json:"certificateDataJson"`
}

func externalRawResultWire(input acme.ClassicExternalSignedResult) ([]byte, error) {
	if input.OrderID == "" || len(input.ChainDER) == 0 ||
		len(input.ChainDER) > 33 ||
		len(input.CertificateDataJSON) > maxClassicExternalResponseDataBytes {
		return nil, errors.New("external response exceeds storage shape")
	}
	chain := make([][]byte, len(input.ChainDER))
	totalDER := 0
	for index, der := range input.ChainDER {
		if len(der) > maxClassicSQLResultRecordBytes-totalDER {
			return nil, errors.New("external response exceeds storage bound")
		}
		totalDER += len(der)
		chain[index] = bytes.Clone(der)
	}
	wire, err := json.Marshal(classicExternalRawResult{
		Version: 4, OrderID: input.OrderID,
		AccountID: input.AccountID, ProvisionerID: input.ProvisionerID,
		OperationID: input.OperationID, CSRHash: input.CSRHash,
		IntentDigest: input.IntentDigest, ChainDER: chain,
		CertificateDataJSON: bytes.Clone(input.CertificateDataJSON),
	})
	if err != nil || len(wire) > maxClassicSQLResultRecordBytes {
		return nil, errors.New("external response exceeds storage bound")
	}
	return wire, nil
}

func (db *DB) readClassicExternalRawResult(orderID string) ([]byte, error) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded external result read unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationResultTable,
		[]byte(orderID), maxClassicSQLResultRecordBytes)
	if err != nil {
		return nil, err
	}
	var record classicExternalRawResult
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		record.Version != 4 || record.OrderID != orderID {
		return nil, errors.New("external raw response is invalid")
	}
	return raw, nil
}

// RecordClassicExternalResponse stores the first bounded provider response
// before certificate parsing. A malformed response remains durable for
// operator reconciliation and cannot authorize a second provider request.
func (db *DB) RecordClassicExternalResponse(ctx context.Context,
	input acme.ClassicExternalSignedResult,
) ([]byte, error) {
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(input.OrderID) {
		return nil, errors.New("external response recording unavailable")
	}
	intent, intentRaw, err := db.readClassicExternalIntent(input.OrderID)
	if err != nil || input.AccountID != intent.AccountID ||
		input.ProvisionerID != intent.ProvisionerID ||
		input.OperationID != intent.OperationID ||
		input.CSRHash != intent.CSRHash ||
		input.IntentDigest != sha256.Sum256(intentRaw) {
		return nil, errors.New("external response differs from intent")
	}
	startRaw, err := db.readClassicExternalStart(input.OrderID)
	if err != nil {
		return nil, err
	}
	var start classicExternalStartRecord
	if json.Unmarshal(startRaw, &start) != nil ||
		start.IntentDigest != input.IntentDigest {
		return nil, errors.New("external signing claim differs")
	}
	wire, err := externalRawResultWire(input)
	if err != nil {
		return nil, err
	}
	getter := db.db.(boundedPointGetter)
	key := []byte(input.OrderID)
	current, err := getter.GetBounded(classicFinalizationResultTable,
		key, maxClassicSQLResultRecordBytes)
	if err == nil {
		if bytes.Equal(current, wire) {
			return wire, nil
		}
		if verified, _, verifyErr := db.readClassicExternalResult(input.OrderID); verifyErr == nil &&
			bytes.Equal(verified.CertificateDataJSON,
				input.CertificateDataJSON) &&
			verified.OperationID == input.OperationID &&
			slices.EqualFunc(verified.ChainDER, input.ChainDER,
				bytes.Equal) {
			return nil, nil
		}
		return nil, errors.New("external response already differs")
	}
	if !nosql.IsErrNotFound(err) {
		return nil, err
	}
	operationKey := classicExternalOperationKey(intent.OperationID)
	operationRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		operationKey, maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(operationRaw, key) {
		return nil, errors.New("external operation reservation differs")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(classicFinalizationTable, key, intentRaw)
	tx.Cmp(classicFinalizationStartedTable, key, startRaw)
	tx.Cmp(classicFinalizationSerialTable, operationKey, operationRaw)
	tx.Cmp(classicFinalizationResultTable, key, nil)
	tx.Set(classicFinalizationResultTable, key, wire)
	if err := db.db.Update(tx); err != nil {
		actual, readErr := db.readClassicExternalRawResult(input.OrderID)
		if readErr == nil && bytes.Equal(actual, wire) {
			return wire, nil
		}
		return nil, fmt.Errorf("external response commit is uncertain: %w", err)
	}
	return wire, nil
}
