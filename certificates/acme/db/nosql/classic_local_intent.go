// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

// The one-use journal is shared by local issuers and attributed SQL orders.
// Its version is distinct from the fixed-issuer SQL finalization format.
type classicLocalIntentRecord struct {
	CertificateDataJSON []byte               `json:"certificateDataJson,omitempty"`
	Assignment          *registry.Assignment `json:"assignment,omitempty"`
	Version             int                  `json:"version"`
	OrderID             string               `json:"orderId"`
	AccountID           string               `json:"accountId"`
	ProvisionerID       string               `json:"provisionerId"`
	CSRKind             string               `json:"csrKind"`
	CSRDER              []byte               `json:"csrDer"`
	CSRHash             [32]byte             `json:"csrHash"`
	Profile             string               `json:"profile,omitempty"`
	IssuerFingerprint   [32]byte             `json:"issuerFingerprint"`
	Serial              string               `json:"serial"`
}

// Unbound journal records retain their existing format. Bound records must
// carry the public attribution before signing, so recovery cannot substitute
// a later provisioner configuration.
func validClassicLocalAttribution(assignment *registry.Assignment, raw []byte, provisionerID string) bool {
	if assignment == nil {
		return len(raw) == 0
	}
	return acme.ValidateClassicSQLCertificateData(raw, provisionerID) == nil
}

func validClassicLocalContext(db *DB, ctx context.Context) bool {
	return db != nil && db.db != nil && (db.mtcLifecycleSupported || db.sqlShared) &&
		ctx != nil && ctx.Err() == nil
}

// NewClassicLocalSerial uses the same reserved random range and uniqueness
// index as durable SQL issuance. The reservation transaction owns collision
// detection; a collision must obtain a new serial before retrying.
func NewClassicLocalSerial() (string, error) {
	return NewClassicSQLSerial()
}

func classicLocalIntentWire(input acme.ClassicLocalFinalizationIntent) (
	classicLocalIntentRecord, []byte, error,
) {
	var record classicLocalIntentRecord
	if input.Assignment != nil && !input.Assignment.Valid() || input.CSR == nil || !validAccountOrderID(input.OrderID) ||
		!validAccountOrderID(input.AccountID) ||
		len(input.ProvisionerID) == 0 ||
		len(input.ProvisionerID) > 255 ||
		input.IssuerFingerprint == [32]byte{} ||
		!acme.ValidClassicSQLSerial(input.Serial) {
		return record, nil, errors.New("invalid local finalization intent")
	}
	if !validClassicLocalAttribution(input.Assignment, input.CertificateDataJSON, input.ProvisionerID) {
		return record, nil, errors.New("invalid local intent attribution")
	}
	der := input.CSR.RawDER()
	if len(der) == 0 || len(der) > maxClassicSQLCSRDERBytes {
		return record, nil, errors.New("local finalization CSR exceeds limit")
	}
	record = classicLocalIntentRecord{
		Version: 1, OrderID: input.OrderID,
		AccountID: input.AccountID, ProvisionerID: input.ProvisionerID,
		CSRDER: bytes.Clone(der), CSRHash: sha256.Sum256(der),
		CertificateDataJSON: bytes.Clone(input.CertificateDataJSON),
		IssuerFingerprint:   input.IssuerFingerprint, Serial: input.Serial,
	}
	if input.Assignment != nil {
		assignment := *input.Assignment
		record.Assignment = &assignment
	}
	switch csr := input.CSR.(type) {
	case acme.ClassicX509CSR:
		parsed, err := x509.ParseCertificateRequest(csr.DER)
		if err != nil || parsed.CheckSignature() != nil {
			return classicLocalIntentRecord{}, nil, errors.New("invalid signed X.509 CSR")
		}
		record.CSRKind = "x509"
	case acme.RoutedSignatureCSR:
		if record.Assignment == nil {
			return classicLocalIntentRecord{}, nil, errors.New("routed CSR lacks issuer assignment")
		}
		if _, err := casapi.ParseSignatureRequest(csr.DER, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}); err != nil {
			return classicLocalIntentRecord{}, nil, errors.New("invalid routed signature request")
		}
		record.CSRKind = "routed"
	case acme.ClassicMixedCSR:
		if _, err := casapi.ParseSignatureRequest(csr.DER, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}); err != nil {
			return classicLocalIntentRecord{}, nil, errors.New("invalid mixed signature request")
		}
		record.CSRKind = "mixed"
	case acme.ClassicCompositeCSR:
		profile, err := csr.Profile.Name()
		if err != nil {
			return classicLocalIntentRecord{}, nil, err
		}
		if _, err := casapi.ParseCompositeRequest(csr.DER, csr.Profile,
			composite.DERLimits{
				MaxBytes: composite.MaxTransportChainDERBytes,
				MaxDepth: 32, MaxElements: 10000,
			}); err != nil {
			return classicLocalIntentRecord{}, nil, err
		}
		record.CSRKind, record.Profile = "composite", profile
	default:
		return classicLocalIntentRecord{}, nil, errors.New("unsupported local CSR type")
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLIntentRecordBytes {
		return classicLocalIntentRecord{}, nil, errors.New("local intent exceeds limit")
	}
	return record, wire, nil
}

func (db *DB) readClassicLocalIntent(orderID string) (
	classicLocalIntentRecord, []byte, error,
) {
	var record classicLocalIntentRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return record, nil, errors.New("bounded local reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationTable,
		[]byte(orderID), maxClassicSQLIntentRecordBytes)
	if err != nil {
		return record, nil, err
	}
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		db.sqlShared && record.Assignment == nil ||
		record.Version != 1 || record.OrderID != orderID ||
		record.Assignment != nil && !record.Assignment.Valid() ||
		!validClassicLocalAttribution(record.Assignment, record.CertificateDataJSON, record.ProvisionerID) ||
		!validAccountOrderID(record.AccountID) ||
		len(record.ProvisionerID) == 0 ||
		len(record.ProvisionerID) > 255 ||
		len(record.CSRDER) == 0 ||
		len(record.CSRDER) > maxClassicSQLCSRDERBytes ||
		sha256.Sum256(record.CSRDER) != record.CSRHash ||
		record.IssuerFingerprint == [32]byte{} ||
		!acme.ValidClassicSQLSerial(record.Serial) {
		return classicLocalIntentRecord{}, nil, errors.New("local intent is invalid")
	}
	switch record.CSRKind {
	case "x509", "mixed":
		if record.Profile != "" {
			return classicLocalIntentRecord{}, nil, errors.New("invalid local CSR profile")
		}
	case "routed":
		if record.Assignment == nil || record.Profile != "" {
			return classicLocalIntentRecord{}, nil, errors.New("invalid routed CSR assignment")
		}
	case "composite":
		if _, err := composite.ProfileFromName(record.Profile); err != nil {
			return classicLocalIntentRecord{}, nil, err
		}
	default:
		return classicLocalIntentRecord{}, nil, errors.New("invalid local CSR kind")
	}
	return record, raw, nil
}

// ReserveClassicLocalFinalization commits the immutable CSR and processing
// order in one embedded transaction. A failed or uncertain commit never
// authorizes a signer invocation.
func (db *DB) ReserveClassicLocalFinalization(ctx context.Context,
	input acme.ClassicLocalFinalizationIntent,
) (*acme.Order, [32]byte, error) {
	var empty [32]byte
	if !validClassicLocalContext(db, ctx) || db.sqlShared && input.Assignment == nil {
		return nil, empty, errors.New("local finalization unavailable")
	}
	record, intentRaw, err := classicLocalIntentWire(input)
	if err != nil {
		return nil, empty, err
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, empty, errors.New("local finalization requires v3 orders")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, empty, errors.New("bounded local reads unavailable")
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(record.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, empty, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != record.AccountID ||
		account.ProvisionerID != record.ProvisionerID ||
		account.Status != acme.StatusValid {
		return nil, empty, acme.ErrAccountKeyInactive
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil {
		return nil, empty, fmt.Errorf("local order lookup failed: %w", err)
	}
	if order == nil ||
		order.AccountID != record.AccountID ||
		!reflect.DeepEqual(order.Assignment, record.Assignment) ||
		order.ProvisionerID != record.ProvisionerID ||
		order.MTC != nil || order.PoP != nil ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return nil, empty, errors.New("local order identity is invalid")
	}
	if order.Status != acme.StatusReady || order.CertificateID != "" || !clock.Now().Before(order.ExpiresAt) {
		return nil, empty, acme.NewError(acme.ErrorOrderNotReadyType, "local order is not ready")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	authzBytes := 0
	deadline := order.ExpiresAt
	for _, id := range order.AuthorizationIDs {
		if !validAccountOrderID(id) {
			return nil, empty, errors.New("local authorization ID is invalid")
		}
		raw, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(raw) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return nil, empty, errors.New("local authorization unavailable")
		}
		authzBytes += len(raw)
		var authz dbAuthz
		if json.Unmarshal(raw, &authz) != nil ||
			authz.ID != id || authz.AccountID != record.AccountID ||
			authz.Status != acme.StatusValid ||
			!clock.Now().Before(authz.ExpiresAt) {
			return nil, empty, errors.New("local authorization is not valid")
		}
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
		tx.Cmp(authzTable, []byte(id), raw)
	}
	serialRaw, err := json.Marshal(classicSQLSerialRecord{
		Version: 1, OrderID: record.OrderID,
		IssuerFingerprint: record.IssuerFingerprint, Serial: record.Serial,
	})
	if err != nil {
		return nil, empty, err
	}
	prior := order.clone()
	order.Status = acme.StatusProcessing
	if err := db.transitionOrderV3Tx(tx, prior, order); err != nil {
		return nil, empty, err
	}
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationSerialTable, []byte(record.Serial), nil)
	tx.Cmp(certBySerialTable, []byte(record.Serial), nil)
	tx.Set(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Set(classicFinalizationSerialTable, []byte(record.Serial), serialRaw)
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
	}
	if err := db.updateClassicJournal(ctx, tx, record.Assignment); err != nil {
		// nosql guarantees that a failed comparison commits no writes. A
		// competing finalizer can therefore be reported as not ready, without
		// treating an I/O failure or lost commit acknowledgment as a refusal.
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) || errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, empty, acme.WrapError(acme.ErrorOrderNotReadyType, err, "local order reservation was refused")
		}
		return nil, empty, fmt.Errorf("local reservation is uncertain: %w", err)
	}
	public, err := dbOrderToACME(order)
	return public, sha256.Sum256(intentRaw), err
}
