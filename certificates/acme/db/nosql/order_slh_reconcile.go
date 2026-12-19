// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// SLHRecoveredResult is a signed, durable result that can be published
// without another CAS call. The caller must verify its chain against the
// configured CA roots and confirm the exact authority store before publish.
type SLHRecoveredResult struct {
	Intent              acme.SLHFinalizationIntent
	Certificate         *acme.Certificate
	ChainDER            [][]byte
	CertificateDataJSON []byte
	CompletedAt         time.Time
}

// GetSLHRecoveredResult reads only one bounded processing order and its
// immutable signing proof. It does not grant a new signing claim or mutate
// either store.
func (db *DB) GetSLHRecoveredResult(ctx context.Context,
	orderID string,
) (SLHRecoveredResult, error) {
	if db == nil || !db.slhFinalizationSupported || ctx == nil ||
		ctx.Err() != nil || !validAccountOrderID(orderID) {
		return SLHRecoveredResult{}, errors.New("SLH recovery input is invalid")
	}
	intent, err := db.GetSLHFinalizationIntent(ctx, orderID)
	if err != nil {
		return SLHRecoveredResult{}, err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return SLHRecoveredResult{}, errors.New("bounded SLH recovery reads are unavailable")
	}
	intentRaw, err := getter.GetBounded(slhFinalizationTable,
		[]byte(orderID), maxSLHIntentRecordBytes)
	if err != nil {
		return SLHRecoveredResult{}, err
	}
	var record slhFinalizationRecord
	if decodeSLHFinalizationRecord(intentRaw, &record) != nil ||
		record.Version != slhFinalizationRecordVersion ||
		record.State != slhFinalizationEngaged ||
		record.OrderID != intent.OrderID ||
		record.AccountID != intent.AccountID ||
		record.ProvisionerID != intent.ProvisionerID ||
		record.CSRHash != intent.CSRHash ||
		!bytes.Equal(record.CSRDER, intent.CSRDER) ||
		record.Serial != intent.Serial ||
		!record.NotBefore.Equal(intent.NotBefore) ||
		!record.NotAfter.Equal(intent.NotAfter) ||
		acme.ValidateClassicSQLCertificateData(
			record.CertificateDataJSON, intent.ProvisionerID) != nil {
		return SLHRecoveredResult{}, errors.New("SLH recovery intent is invalid")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil || order == nil || order.Status != acme.StatusProcessing ||
		order.CertificateID != "" || order.MTC != nil ||
		order.MTCLifecycle != nil || order.PoP != nil ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID {
		return SLHRecoveredResult{}, errors.New("SLH recovery order differs")
	}
	result, resultRaw, err := db.readSLHSignedResult(orderID)
	if err != nil || result.CSRHash != intent.CSRHash ||
		result.Serial != intent.Serial ||
		!bytes.Equal(result.CertificateDataJSON,
			record.CertificateDataJSON) ||
		composite.CheckTransportChain(result.ChainDER) != nil {
		return SLHRecoveredResult{}, errors.New("SLH signed recovery proof is invalid")
	}
	if _, err := db.readSLHProcessingIndex(orderID, resultRaw); err != nil {
		return SLHRecoveredResult{}, err
	}
	var bundle []byte
	for _, der := range result.ChainDER {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	chain, err := parseBundle(bundle)
	if err != nil || len(chain) != len(result.ChainDER) {
		return SLHRecoveredResult{}, errors.New("SLH signed chain cannot be restored")
	}
	cert := &acme.Certificate{
		AccountID:     intent.AccountID,
		OrderID:       intent.OrderID,
		Leaf:          chain[0],
		Intermediates: chain[1:],
	}
	if validateSLHSignedResult(intent, cert) != nil {
		return SLHRecoveredResult{}, errors.New("SLH signed leaf differs from intent")
	}
	if validateSLHOrderIdentifiers(order, intent, cert) != nil {
		return SLHRecoveredResult{},
			errors.New("SLH recovery identifiers differ from order")
	}
	return SLHRecoveredResult{
		Intent:              intent,
		Certificate:         cert,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: bytes.Clone(result.CertificateDataJSON),
		CompletedAt:         result.CompletedAt,
	}, nil
}
