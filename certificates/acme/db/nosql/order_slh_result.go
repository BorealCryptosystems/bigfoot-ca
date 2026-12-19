// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxSLHResultRecordBytes = 1 << 20
const maxSLHCertificateDataBytes = 4 << 10
const slhSignedResultRecordVersion = 3

type slhSignedResultRecord struct {
	Version             int       `json:"version"`
	OrderID             string    `json:"orderId"`
	CSRHash             [32]byte  `json:"csrHash"`
	Serial              string    `json:"serial"`
	ChainDER            [][]byte  `json:"chainDer"`
	CertificateDataJSON []byte    `json:"certificateDataJson"`
	CompletedAt         time.Time `json:"completedAt"`
	ClaimAuthorized     bool      `json:"claimAuthorized"`
}

func slhResultChain(cert *acme.Certificate) ([][]byte, error) {
	if cert == nil || cert.Leaf == nil || len(cert.Leaf.Raw) == 0 ||
		len(cert.Intermediates) == 0 {
		return nil, errors.New("SLH signed chain is unavailable")
	}
	chain := make([][]byte, 0, 1+len(cert.Intermediates))
	chain = append(chain, bytes.Clone(cert.Leaf.Raw))
	for _, intermediate := range cert.Intermediates {
		if intermediate == nil || len(intermediate.Raw) == 0 {
			return nil, errors.New("SLH issuer DER is unavailable")
		}
		chain = append(chain, bytes.Clone(intermediate.Raw))
	}
	if err := composite.CheckTransportChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

func (db *DB) readSLHSignedResult(orderID string) (
	slhSignedResultRecord, []byte, error,
) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return slhSignedResultRecord{}, nil,
			errors.New("bounded SLH result reads are unavailable")
	}
	raw, err := getter.GetBounded(slhFinalizationResultTable,
		[]byte(orderID), maxSLHResultRecordBytes)
	if err != nil {
		return slhSignedResultRecord{}, nil, err
	}
	var result slhSignedResultRecord
	if canonicalClassicSQLRecord(raw, &result) != nil ||
		result.Version != slhSignedResultRecordVersion ||
		result.OrderID != orderID ||
		result.CSRHash == [32]byte{} || result.Serial == "" ||
		result.CompletedAt.IsZero() || !result.ClaimAuthorized ||
		len(result.CertificateDataJSON) == 0 ||
		len(result.CertificateDataJSON) > maxSLHCertificateDataBytes ||
		composite.CheckTransportChain(result.ChainDER) != nil {
		return slhSignedResultRecord{}, nil,
			errors.New("SLH signed result is invalid")
	}
	return result, raw, nil
}

// RecordSLHSignedResult persists the exact verified DER before the authority
// attempts its own certificate store. The signed result survives expiry and
// account deactivation; those events cannot authorize a second signature.
func (db *DB) RecordSLHSignedResult(ctx context.Context,
	intent acme.SLHFinalizationIntent, cert *acme.Certificate,
) error {
	if db == nil || !db.slhFinalizationSupported || ctx == nil ||
		ctx.Err() != nil || validateSLHFinalizationIntent(intent) != nil ||
		cert == nil || cert.AccountID != intent.AccountID ||
		cert.OrderID != intent.OrderID ||
		validateSLHSignedResult(intent, cert) != nil {
		return errors.New("invalid SLH signed result")
	}
	chain, err := slhResultChain(cert)
	if err != nil {
		return err
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded SLH result reads are unavailable")
	}
	intentRaw, err := getter.GetBounded(slhFinalizationTable,
		[]byte(intent.OrderID), maxSLHIntentRecordBytes)
	if err != nil {
		return err
	}
	var signedIntent slhFinalizationRecord
	if decodeSLHFinalizationRecord(intentRaw, &signedIntent) != nil ||
		signedIntent.Version != slhFinalizationRecordVersion ||
		signedIntent.State != slhFinalizationEngaged ||
		signedIntent.OrderID != intent.OrderID ||
		signedIntent.AccountID != intent.AccountID ||
		signedIntent.ProvisionerID != intent.ProvisionerID ||
		signedIntent.CSRHash != intent.CSRHash ||
		!bytes.Equal(signedIntent.CSRDER, intent.CSRDER) ||
		signedIntent.Serial != intent.Serial ||
		!signedIntent.NotBefore.Equal(intent.NotBefore) ||
		!signedIntent.NotAfter.Equal(intent.NotAfter) {
		return errors.New("SLH signed intent differs")
	}
	order, err := db.getDBOrder(ctx, intent.OrderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID {
		return errors.New("SLH processing order differs")
	}
	serialRaw, err := getter.GetBounded(slhFinalizationSerialTable,
		[]byte(intent.Serial), 255)
	if err != nil || !bytes.Equal(serialRaw, []byte(intent.OrderID)) {
		return errors.New("SLH serial reservation differs")
	}
	if existing, existingRaw, readErr := db.readSLHSignedResult(intent.OrderID); readErr == nil {
		if existing.CSRHash == intent.CSRHash &&
			existing.Serial == intent.Serial &&
			bytes.Equal(existing.CertificateDataJSON,
				signedIntent.CertificateDataJSON) &&
			len(existing.ChainDER) == len(chain) {
			matched := true
			for index := range chain {
				matched = matched && bytes.Equal(
					existing.ChainDER[index], chain[index])
			}
			if matched {
				if _, err := db.readSLHProcessingIndex(intent.OrderID,
					existingRaw); err != nil {
					return err
				}
				return nil
			}
		}
		return errors.New("SLH result differs from durable signed result")
	} else if !nosql.IsErrNotFound(readErr) {
		return readErr
	}
	if acme.ValidateClassicSQLCertificateData(
		signedIntent.CertificateDataJSON, intent.ProvisionerID) != nil {
		return errors.New("SLH signing attribution is invalid")
	}
	completedAt, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	result := slhSignedResultRecord{
		Version: slhSignedResultRecordVersion, OrderID: intent.OrderID,
		CSRHash: intent.CSRHash, Serial: intent.Serial,
		ChainDER:            chain,
		CertificateDataJSON: bytes.Clone(signedIntent.CertificateDataJSON),
		CompletedAt:         completedAt.UTC(),
		ClaimAuthorized:     true,
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > maxSLHResultRecordBytes {
		return errors.New("SLH signed result exceeds storage limit")
	}
	indexRaw, err := encodeSLHProcessingIndex(intent.OrderID, encoded)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(slhFinalizationTable, []byte(intent.OrderID), intentRaw)
	tx.Cmp(slhFinalizationSerialTable, []byte(intent.Serial), serialRaw)
	tx.Cmp(slhFinalizationResultTable, []byte(intent.OrderID), nil)
	tx.Cmp(slhProcessingResultIndexTable, []byte(intent.OrderID), nil)
	tx.Set(slhFinalizationResultTable, []byte(intent.OrderID), encoded)
	tx.Set(slhProcessingResultIndexTable, []byte(intent.OrderID), indexRaw)
	if err := db.db.Update(tx); err != nil {
		_, durable, readErr := db.readSLHSignedResult(intent.OrderID)
		if readErr != nil || !bytes.Equal(durable, encoded) {
			return errors.New("SLH result persistence is uncertain")
		}
		if _, err := db.readSLHProcessingIndex(intent.OrderID,
			durable); err != nil {
			return errors.New("SLH result index persistence is uncertain")
		}
	}
	return nil
}
