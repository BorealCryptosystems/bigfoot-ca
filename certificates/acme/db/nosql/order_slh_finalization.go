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
	"io"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	badgerV1 "github.com/dgraph-io/badger"
	badgerV2 "github.com/dgraph-io/badger/v2"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxSLHFinalizationCSRBytes = 1 << 20
const maxSLHIntentRecordBytes = 2 << 20
const slhFinalizationReserved = "reserved-v1"
const slhFinalizationEngaged = "engaged-v1"
const slhFinalizationRecordVersion = 2

var slhFinalizationDERLimits = composite.DERLimits{
	MaxBytes:    maxSLHFinalizationCSRBytes,
	MaxDepth:    32,
	MaxElements: 10000,
}

type slhFinalizationRecord struct {
	Version             int       `json:"version"`
	State               string    `json:"state"`
	OrderID             string    `json:"orderId"`
	AccountID           string    `json:"accountId"`
	ProvisionerID       string    `json:"provisionerId"`
	CSRDER              []byte    `json:"csrDer"`
	CSRHash             [32]byte  `json:"csrHash"`
	Serial              string    `json:"serial"`
	NotBefore           time.Time `json:"notBefore"`
	NotAfter            time.Time `json:"notAfter"`
	CertificateDataJSON []byte    `json:"certificateDataJson,omitempty"`
	ClaimAuthorized     bool      `json:"claimAuthorized,omitempty"`
}

func validateSLHFinalizationIntent(intent acme.SLHFinalizationIntent) error {
	serial := new(big.Int)
	parsed, ok := serial.SetString(intent.Serial, 10)
	if !ok || parsed.Sign() <= 0 || parsed.BitLen() != 159 ||
		parsed.String() != intent.Serial ||
		!validAccountOrderID(intent.OrderID) ||
		!validAccountOrderID(intent.AccountID) ||
		!validAccountOrderProvisionerID(intent.ProvisionerID) ||
		len(intent.CSRDER) == 0 || len(intent.CSRDER) > maxSLHFinalizationCSRBytes ||
		sha256.Sum256(intent.CSRDER) != intent.CSRHash ||
		intent.NotBefore.IsZero() || !intent.NotBefore.Before(intent.NotAfter) ||
		intent.NotBefore.Nanosecond() != 0 || intent.NotAfter.Nanosecond() != 0 {
		return errors.New("invalid SLH finalization intent")
	}
	return nil
}

// The persisted certificate bytes must carry the key from the exact CSR
// reserved before signing. Metadata supplied by the caller is not evidence
// for this binding because certificateRecord stores Leaf.Raw.
func validateSLHSignedResult(intent acme.SLHFinalizationIntent,
	cert *acme.Certificate,
) error {
	if cert == nil || cert.Leaf == nil || len(cert.Leaf.Raw) == 0 {
		return errors.New("SLH certificate bytes are unavailable")
	}
	request, err := casapi.ParseNativeOrSLHRequest(
		intent.CSRDER, slhFinalizationDERLimits)
	if err != nil {
		return errors.New("reserved SLH CSR is invalid")
	}
	requestMetadata, err := request.SignatureProjection()
	if err != nil {
		return errors.New("reserved SLH CSR metadata is invalid")
	}
	issued, err := composite.ParseSLHCertificate(
		cert.Leaf.Raw, slhFinalizationDERLimits)
	if err != nil {
		return errors.New("signed SLH DER is invalid")
	}
	issuedMetadata, err := issued.Metadata()
	if err != nil || issuedMetadata.SerialNumber == nil ||
		issuedMetadata.SerialNumber.String() != intent.Serial ||
		!issuedMetadata.NotBefore.Equal(intent.NotBefore) ||
		!issuedMetadata.NotAfter.Equal(intent.NotAfter) ||
		!bytes.Equal(issuedMetadata.RawSubjectPublicKeyInfo,
			requestMetadata.RawSubjectPublicKeyInfo) ||
		!bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo,
			issuedMetadata.RawSubjectPublicKeyInfo) {
		return errors.New("signed SLH DER differs from reserved CSR")
	}
	return nil
}

func validateSLHOrderIdentifiers(order *dbOrder,
	intent acme.SLHFinalizationIntent, cert *acme.Certificate,
) error {
	if order == nil || cert == nil || cert.Leaf == nil {
		return errors.New("SLH order identifiers are unavailable")
	}
	request, err := casapi.ParseNativeOrSLHRequest(
		intent.CSRDER, slhFinalizationDERLimits)
	if err != nil {
		return errors.New("reserved SLH CSR is invalid")
	}
	csr, err := request.SignatureProjection()
	publicOrder, orderErr := dbOrderToACME(order)
	if err != nil || csr == nil || orderErr != nil ||
		acme.ValidateIssuedOrderIdentifiers(publicOrder, cert.Leaf, csr) != nil {
		return errors.New("SLH leaf identifiers differ from order")
	}
	return nil
}

// ReserveSLHFinalization atomically claims a ready, owned order and its serial.
// The caller must have validated the signed CSR and prepared the final model.
// A retry reads the existing order; it never acquires a second signing claim.
func (db *DB) ReserveSLHFinalization(ctx context.Context,
	intent acme.SLHFinalizationIntent,
) (*acme.Order, error) {
	if db == nil || !db.slhFinalizationSupported || ctx == nil || ctx.Err() != nil ||
		validateSLHFinalizationIntent(intent) != nil {
		return nil, errors.New("SLH finalization reservation is unavailable")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()

	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded SLH finalization reads are unavailable")
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(intent.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != intent.AccountID || account.Status != acme.StatusValid ||
		account.ProvisionerID != intent.ProvisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"SLH finalization account is not active for this provisioner")
	}
	order, err := db.getDBOrder(ctx, intent.OrderID)
	if err == nil && order != nil && order.Status == acme.StatusValid {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"SLH order is already finalized")
	}
	if err != nil || order == nil || order.ID != intent.OrderID ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"SLH finalization order is not owned by the account")
	}
	if order.Status != acme.StatusReady || order.CertificateID != "" ||
		order.MTC != nil || order.MTCLifecycle != nil || order.PoP != nil ||
		(!db.sqlShared && !clock.Now().Before(order.ExpiresAt)) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > acme.MaxOrderIdentifiers {
		return nil, acme.NewError(acme.ErrorOrderNotReadyType,
			"SLH finalization order is not ready")
	}
	if _, err := db.orderV3Active(); err != nil || len(order.stateRaw) == 0 {
		return nil, errors.New("SLH order lacks v3 state")
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(intent.AccountID), accountRaw)
	deadline := order.ExpiresAt
	if db.sqlShared {
		indexKey, keyErr := accountOrderIndexKey(order)
		if keyErr != nil {
			return nil, keyErr
		}
		tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
		tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
		tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
		tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	}
	for _, authzID := range order.AuthorizationIDs {
		authzRaw, err := getter.GetBounded(authzTable,
			[]byte(authzID), maxClassicSQLAuthorizationRecordBytes)
		if err != nil {
			return nil, err
		}
		var authz dbAuthz
		if json.Unmarshal(authzRaw, &authz) != nil ||
			authz.ID != authzID || authz.AccountID != intent.AccountID ||
			authz.Status != acme.StatusValid ||
			(!db.sqlShared && !clock.Now().Before(authz.ExpiresAt)) {
			return nil, acme.NewError(acme.ErrorUnauthorizedType,
				"SLH finalization authorization is not valid")
		}
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
		tx.Cmp(authzTable, []byte(authzID), authzRaw)
	}
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
	}
	record := slhFinalizationRecord{
		Version:       slhFinalizationRecordVersion,
		State:         slhFinalizationReserved,
		OrderID:       intent.OrderID,
		AccountID:     intent.AccountID,
		ProvisionerID: intent.ProvisionerID,
		CSRDER:        bytes.Clone(intent.CSRDER),
		CSRHash:       intent.CSRHash,
		Serial:        intent.Serial,
		NotBefore:     intent.NotBefore.UTC(),
		NotAfter:      intent.NotAfter.UTC(),
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxSLHIntentRecordBytes {
		return nil, errors.New("SLH signing intent exceeds storage limit")
	}
	prior := order.clone()
	order.Status = acme.StatusProcessing
	tx.Cmp(slhFinalizationTable, []byte(intent.OrderID), nil)
	tx.Cmp(slhFinalizationSerialTable, []byte(intent.Serial), nil)
	tx.Cmp(certBySerialTable, []byte(intent.Serial), nil)
	tx.Set(slhFinalizationTable, []byte(intent.OrderID), encoded)
	tx.Set(slhFinalizationSerialTable, []byte(intent.Serial), []byte(intent.OrderID))
	if err := db.transitionOrderV3Tx(tx, prior, order); err != nil {
		return nil, err
	}
	if db.sqlShared {
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, err
		}
	}
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"SLH finalization order or authorization expired")
		}
		if errors.Is(err, database.ErrCompareFailed) ||
			errors.Is(err, badgerV1.ErrConflict) ||
			errors.Is(err, badgerV2.ErrConflict) {
			return nil, acme.NewError(acme.ErrorOrderNotReadyType,
				"SLH finalization state changed during reservation")
		}
		return nil, fmt.Errorf("%w: storage outcome is uncertain", acme.ErrSLHReservationUncertain)
	}
	result, err := dbOrderToACME(order)
	if err != nil {
		return nil, fmt.Errorf("%w: committed intent cannot be reread",
			acme.ErrSLHReservationUncertain)
	}
	return result, nil
}

// CompleteSLHFinalization publishes the exact signed certificate and the
// terminal order in one compare-and-swap transaction. A failed or uncertain
// commit leaves the durable signing claim in place for reconciliation.
func (db *DB) CompleteSLHFinalization(ctx context.Context,
	intent acme.SLHFinalizationIntent, cert *acme.Certificate,
) (*acme.Order, error) {
	if db == nil || !db.slhFinalizationSupported || ctx == nil ||
		ctx.Err() != nil || validateSLHFinalizationIntent(intent) != nil ||
		cert == nil || cert.Leaf == nil || cert.Leaf.SerialNumber == nil ||
		cert.AccountID != intent.AccountID || cert.OrderID != intent.OrderID ||
		cert.Leaf.SerialNumber.String() != intent.Serial ||
		!cert.Leaf.NotBefore.Equal(intent.NotBefore) ||
		!cert.Leaf.NotAfter.Equal(intent.NotAfter) ||
		validateSLHSignedResult(intent, cert) != nil {
		return nil, errors.New("invalid SLH finalization result")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	// The durable intent is the earlier authorization decision. Account
	// deactivation blocks new reservations, but must not erase a completed
	// issuance fact when the exact signed certificate is available.
	order, err := db.getDBOrder(ctx, intent.OrderID)
	if err != nil || order == nil || order.ID != intent.OrderID ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.MTC != nil || order.MTCLifecycle != nil || order.PoP != nil {
		return nil, errors.New("SLH processing order changed")
	}
	if err := validateSLHOrderIdentifiers(order, intent, cert); err != nil {
		return nil, err
	}
	if _, err := db.orderV3Active(); err != nil || len(order.stateRaw) == 0 {
		return nil, errors.New("SLH order lacks v3 state")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded SLH result reads are unavailable")
	}
	recordRaw, err := getter.GetBounded(slhFinalizationTable,
		[]byte(intent.OrderID), maxSLHIntentRecordBytes)
	if err != nil {
		return nil, err
	}
	var record slhFinalizationRecord
	if decodeSLHFinalizationRecord(recordRaw, &record) != nil ||
		record.Version != slhFinalizationRecordVersion ||
		record.State != slhFinalizationEngaged ||
		record.OrderID != intent.OrderID ||
		record.AccountID != intent.AccountID ||
		record.ProvisionerID != intent.ProvisionerID ||
		record.CSRHash != intent.CSRHash ||
		!bytes.Equal(record.CSRDER, intent.CSRDER) ||
		record.Serial != intent.Serial ||
		!record.NotBefore.Equal(intent.NotBefore) ||
		!record.NotAfter.Equal(intent.NotAfter) {
		return nil, errors.New("SLH signing intent changed")
	}
	owner, err := getter.GetBounded(slhFinalizationSerialTable,
		[]byte(intent.Serial), 255)
	if err != nil || !bytes.Equal(owner, []byte(intent.OrderID)) {
		return nil, errors.New("SLH serial reservation changed")
	}
	result, resultRaw, err := db.readSLHSignedResult(intent.OrderID)
	if err != nil || result.CSRHash != intent.CSRHash ||
		result.Serial != intent.Serial ||
		!bytes.Equal(result.CertificateDataJSON,
			record.CertificateDataJSON) ||
		acme.ValidateClassicSQLCertificateData(
			result.CertificateDataJSON, intent.ProvisionerID) != nil {
		return nil, errors.New("durable SLH signed result is unavailable")
	}
	recoveryIndexRaw, err := db.readSLHProcessingIndex(intent.OrderID,
		resultRaw)
	if err != nil {
		return nil, err
	}
	chain, err := slhResultChain(cert)
	if err != nil || len(chain) != len(result.ChainDER) {
		return nil, errors.New("signed SLH chain differs from durable result")
	}
	for index := range chain {
		if !bytes.Equal(chain[index], result.ChainDER[index]) {
			return nil, errors.New("signed SLH DER differs from durable result")
		}
	}
	comparator, ok := db.db.(interface {
		CompareExactSLHACMECertificate(context.Context, *database.Tx,
			authoritydb.ExactSLHACMECertificate) error
	})
	if !ok {
		return nil, errors.New("exact SLH authority certificate is unavailable")
	}
	exactAuthorityValue := authoritydb.ExactSLHACMECertificate{
		Serial:              intent.Serial,
		ProvisionerID:       intent.ProvisionerID,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	}
	cert.ID, err = randID()
	if err != nil {
		return nil, err
	}
	certRecord, serial, err := certificateRecord(cert)
	if err != nil || serial != intent.Serial {
		return nil, errors.New("invalid signed SLH certificate record")
	}
	certRaw, err := json.Marshal(certRecord)
	if err != nil {
		return nil, err
	}
	serialRaw, err := json.Marshal(&dbSerial{
		Serial: serial, CertificateID: cert.ID,
	})
	if err != nil {
		return nil, err
	}
	prior := order.clone()
	order.Status = acme.StatusValid
	order.CertificateID = cert.ID
	tx := new(database.Tx)
	if err := db.setOrderV3RetentionFromCertificateWithContext(ctx,
		order, cert); err != nil {
		return nil, err
	}
	if err := db.transitionOrderV3Tx(tx, prior, order); err != nil {
		return nil, err
	}
	tx.Cmp(slhFinalizationTable, []byte(intent.OrderID), recordRaw)
	tx.Cmp(slhFinalizationSerialTable, []byte(intent.Serial), owner)
	tx.Cmp(slhFinalizationResultTable, []byte(intent.OrderID), resultRaw)
	tx.Cmp(slhProcessingResultIndexTable,
		[]byte(intent.OrderID), recoveryIndexRaw)
	tx.Cmp(certTable, []byte(cert.ID), nil)
	tx.Cmp(certBySerialTable, []byte(serial), nil)
	tx.Set(certTable, []byte(cert.ID), certRaw)
	tx.Set(certBySerialTable, []byte(serial), serialRaw)
	tx.Del(slhFinalizationTable, []byte(intent.OrderID))
	tx.Del(slhFinalizationSerialTable, []byte(intent.Serial))
	tx.Del(slhProcessingResultIndexTable, []byte(intent.OrderID))
	if err := comparator.CompareExactSLHACMECertificate(ctx,
		tx, exactAuthorityValue); err != nil {
		return nil, err
	}
	if db.sqlShared {
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, err
		}
	}
	if err := db.db.Update(tx); err != nil {
		latest, readErr := db.getDBOrder(ctx, intent.OrderID)
		if readErr == nil && latest != nil &&
			latest.Status == acme.StatusValid {
			if result, recoveryErr := db.recoverCompletedSLHFinalization(
				ctx, latest, intent, cert); recoveryErr == nil {
				return result, nil
			}
		}
		return nil, errors.New("SLH publication outcome is uncertain")
	}
	return dbOrderToACME(order)
}

func (db *DB) recoverCompletedSLHFinalization(ctx context.Context,
	order *dbOrder, intent acme.SLHFinalizationIntent,
	result *acme.Certificate,
) (*acme.Order, error) {
	if order == nil || order.Status != acme.StatusValid ||
		order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.CertificateID == "" || result == nil || result.Leaf == nil {
		return nil, errors.New("SLH issuance result is not recoverable")
	}
	stored, err := db.GetCertificate(ctx, order.CertificateID)
	if err != nil || stored == nil || stored.Leaf == nil ||
		stored.AccountID != intent.AccountID ||
		stored.OrderID != intent.OrderID ||
		stored.Leaf.SerialNumber == nil ||
		stored.Leaf.SerialNumber.String() != intent.Serial ||
		!bytes.Equal(stored.Leaf.Raw, result.Leaf.Raw) ||
		len(stored.Intermediates) != len(result.Intermediates) {
		return nil, errors.New("stored SLH certificate differs from signed result")
	}
	for i, intermediate := range stored.Intermediates {
		if intermediate == nil || result.Intermediates[i] == nil ||
			!bytes.Equal(intermediate.Raw, result.Intermediates[i].Raw) {
			return nil, errors.New("stored SLH chain differs from signed result")
		}
	}
	result.ID = order.CertificateID
	return dbOrderToACME(order)
}

// GetSLHFinalizationIntent reads the private durable signing input. It does
// not grant a new signing claim and must only be used by the current owner or
// the offline recovery path after the previous owner has stopped.
func (db *DB) GetSLHFinalizationIntent(ctx context.Context,
	orderID string,
) (acme.SLHFinalizationIntent, error) {
	if db == nil || !db.slhFinalizationSupported || ctx == nil || ctx.Err() != nil || orderID == "" {
		return acme.SLHFinalizationIntent{}, errors.New("SLH finalization is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return acme.SLHFinalizationIntent{},
			errors.New("bounded SLH intent reads are unavailable")
	}
	encoded, err := getter.GetBounded(slhFinalizationTable,
		[]byte(orderID), maxSLHIntentRecordBytes)
	if err != nil {
		return acme.SLHFinalizationIntent{}, err
	}
	var record slhFinalizationRecord
	if decodeSLHFinalizationRecord(encoded, &record) != nil ||
		record.Version != slhFinalizationRecordVersion ||
		(record.State != slhFinalizationReserved &&
			record.State != slhFinalizationEngaged) ||
		record.State == slhFinalizationEngaged &&
			acme.ValidateClassicSQLCertificateData(
				record.CertificateDataJSON, record.ProvisionerID) != nil ||
		record.OrderID != orderID {
		return acme.SLHFinalizationIntent{}, errors.New("invalid SLH finalization record")
	}
	intent := acme.SLHFinalizationIntent{
		OrderID:       record.OrderID,
		AccountID:     record.AccountID,
		ProvisionerID: record.ProvisionerID,
		CSRDER:        bytes.Clone(record.CSRDER),
		CSRHash:       record.CSRHash,
		Serial:        record.Serial,
		NotBefore:     record.NotBefore,
		NotAfter:      record.NotAfter,
	}
	if err := validateSLHFinalizationIntent(intent); err != nil {
		return acme.SLHFinalizationIntent{}, err
	}
	return intent, nil
}

// CheckSLHFinalization validates a processing order's private binding. A
// missing binding is distinct from a corrupt one so other issuance modes keep
// their existing processing-state checks.
func (db *DB) CheckSLHFinalization(ctx context.Context,
	orderID, accountID string, csrHash [32]byte,
) error {
	if db != nil && !db.slhFinalizationSupported {
		return acme.ErrNotFound
	}
	if db == nil || ctx == nil || ctx.Err() != nil ||
		orderID == "" || accountID == "" {
		return errors.New("SLH finalization is unavailable")
	}
	intent, err := db.GetSLHFinalizationIntent(ctx, orderID)
	if err != nil {
		if nosql.IsErrNotFound(err) {
			return acme.ErrNotFound
		}
		return err
	}
	if intent.AccountID != accountID ||
		csrHash != [32]byte{} && csrHash != intent.CSRHash {
		return errors.New("SLH finalization binding differs")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil || order == nil ||
		order.Status != acme.StatusProcessing ||
		order.AccountID != accountID || order.ProvisionerID != intent.ProvisionerID ||
		order.CertificateID != "" || order.MTC != nil ||
		order.MTCLifecycle != nil || order.PoP != nil {
		return errors.New("SLH processing order is invalid")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded SLH serial reads are unavailable")
	}
	owner, err := getter.GetBounded(slhFinalizationSerialTable,
		[]byte(intent.Serial), maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(owner, []byte(orderID)) {
		return errors.New("SLH serial reservation differs")
	}
	return nil
}

func decodeSLHFinalizationRecord(encoded []byte,
	record *slhFinalizationRecord,
) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(record); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("SLH finalization has trailing data")
	}
	if record.State == slhFinalizationReserved && record.ClaimAuthorized ||
		record.State == slhFinalizationEngaged && !record.ClaimAuthorized {
		return errors.New("SLH finalization claim proof is inconsistent")
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return errors.New("SLH finalization is noncanonical")
	}
	return nil
}
