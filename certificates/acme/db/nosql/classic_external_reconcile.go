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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

// MarkClassicExternalProfileValidated records that the exact response passed
// the approved template and order checks. The digest is of the immutable
// template snapshot captured before the provider call. It cannot turn a raw
// or unverified response into a publishable result.
func (db *DB) MarkClassicExternalProfileValidated(ctx context.Context,
	orderID string, approvedDigest [32]byte,
) error {
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(orderID) || approvedDigest == [32]byte{} {
		return errors.New("external profile decision is unavailable")
	}
	_, resultRaw, err := db.readClassicExternalResult(orderID)
	if err != nil {
		return err
	}
	startRaw, err := db.readClassicExternalStart(orderID)
	if err != nil {
		return err
	}
	var start classicExternalStartRecord
	if json.Unmarshal(startRaw, &start) != nil {
		return errors.New("external signing claim is invalid")
	}
	approved, err := authority.ParseExternalApprovedTemplate(
		start.ApprovedTemplate)
	if err != nil || approved.Digest() != approvedDigest {
		return errors.New("external approval snapshot differs")
	}
	resultDigest := sha256.Sum256(resultRaw)
	if !start.ResultBoundToClaim ||
		start.ResultDigest != hex.EncodeToString(resultDigest[:]) {
		return errors.New("external result has no signing claim proof")
	}
	if start.ProfileValidated {
		if start.ApprovedDigest == approvedDigest {
			return nil
		}
		return errors.New("external profile decision differs")
	}
	start.ProfileValidated = true
	start.ApprovedDigest = approvedDigest
	next, err := json.Marshal(start)
	if err != nil || len(next) > maxClassicExternalStartRecordBytes {
		return errors.New("external profile decision exceeds storage bound")
	}
	key := []byte(orderID)
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(classicFinalizationResultTable, key, resultRaw)
	tx.Cmp(classicFinalizationStartedTable, key, startRaw)
	tx.Set(classicFinalizationStartedTable, key, next)
	if err := db.db.Update(tx); err != nil {
		actual, readErr := db.readClassicExternalStart(orderID)
		if readErr == nil && bytes.Equal(actual, next) {
			return nil
		}
		return fmt.Errorf("external profile decision commit is uncertain: %w", err)
	}
	return nil
}

// ReconcileClassicExternalOrder only stores and publishes an earlier exact
// provider result. It never invokes the provider and refuses raw, invalid or
// unvalidated responses. The caller must run this under operator control.
func (db *DB) ReconcileClassicExternalOrder(ctx context.Context,
	orderID string,
) (*acme.Order, error) {
	if !validClassicExternalContext(db, ctx) ||
		!validAccountOrderID(orderID) {
		return nil, errors.New("external reconciliation unavailable")
	}
	current, err := db.GetOrder(ctx, orderID)
	if err != nil || current == nil ||
		current.Status != acme.StatusProcessing &&
			current.Status != acme.StatusValid &&
			current.Status != acme.StatusInvalid {
		return nil, errors.New("external order is not reconcilable")
	}
	result, err := db.GetClassicExternalSignedResult(ctx, orderID)
	if err != nil {
		raw, rawErr := db.readClassicExternalRawResult(orderID)
		if rawErr != nil {
			return nil, err
		}
		var response classicExternalRawResult
		if json.Unmarshal(raw, &response) != nil {
			return nil, errors.New("external raw response is invalid")
		}
		result, err = db.RecordClassicExternalSignedResult(ctx,
			acme.ClassicExternalSignedResult{
				OrderID:             response.OrderID,
				AccountID:           response.AccountID,
				ProvisionerID:       response.ProvisionerID,
				OperationID:         response.OperationID,
				CSRHash:             response.CSRHash,
				IntentDigest:        response.IntentDigest,
				ChainDER:            response.ChainDER,
				CertificateDataJSON: response.CertificateDataJSON,
			})
		if err != nil {
			return nil, err
		}
	}
	startRaw, err := db.readClassicExternalStart(orderID)
	if err != nil {
		return nil, err
	}
	var start classicExternalStartRecord
	if json.Unmarshal(startRaw, &start) != nil ||
		!start.ResultBoundToClaim {
		return nil, errors.New("external result has no signing claim proof")
	}
	approved, err := authority.ParseExternalApprovedTemplate(
		start.ApprovedTemplate)
	if err != nil {
		return nil, err
	}
	issued, err := x509.ParseCertificate(result.ChainDER[0])
	if err != nil ||
		authority.ValidateExternalIssuedTemplate(approved, issued) != nil {
		return nil, errors.New("external result exceeds approved profile")
	}
	if err := acme.ValidateClassicExternalIssuedOrder(current,
		result); err != nil {
		return nil, err
	}
	if err := db.MarkClassicExternalProfileValidated(ctx,
		orderID, approved.Digest()); err != nil {
		return nil, err
	}
	store, ok := db.db.(interface {
		StoreClassicExternalCertificate(
			authoritydb.ClassicExternalCACertificate) error
	})
	if !ok {
		return nil, errors.New("external CA store is unavailable")
	}
	if err := store.StoreClassicExternalCertificate(
		authoritydb.ClassicExternalCACertificate{
			OrderID: result.OrderID, AccountID: result.AccountID,
			ProvisionerID: result.ProvisionerID,
			OperationID:   result.OperationID, CSRHash: result.CSRHash,
			IntentDigest: result.IntentDigest, Serial: result.Serial,
			IssuerFingerprint:   result.IssuerFingerprint,
			ChainDER:            result.ChainDER,
			CertificateDataJSON: result.CertificateDataJSON,
		}); err != nil {
		return nil, err
	}
	return db.PublishClassicExternalSignedResult(ctx, orderID)
}
