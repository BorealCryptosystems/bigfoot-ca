// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

const maxClassicSQLCSRDERBytes = 1 << 20
const maxClassicSQLIntentRecordBytes = 2 << 20
const maxClassicSQLAccountRecordBytes = 2 << 20
const maxClassicSQLAuthorizationRecordBytes = 1 << 20
const maxClassicSQLAuthorizationCompareBytes = 16 << 20
const maxClassicSQLAuthorizations = acme.MaxOrderIdentifiers

type classicSQLIntentRecord struct {
	Version           int      `json:"version"`
	OrderID           string   `json:"orderId"`
	AccountID         string   `json:"accountId"`
	ProvisionerID     string   `json:"provisionerId"`
	CSRKind           string   `json:"csrKind"`
	CSRDER            []byte   `json:"csrDer"`
	CSRHash           [32]byte `json:"csrHash"`
	Profile           string   `json:"profile,omitempty"`
	IssuerFingerprint [32]byte `json:"issuerFingerprint"`
	Serial            string   `json:"serial"`
	OwnerID           string   `json:"ownerId"`
	OwnerGeneration   uint64   `json:"ownerGeneration"`
	OwnerTokenHash    [32]byte `json:"ownerTokenHash"`
	Outcome           string   `json:"outcome,omitempty"`
}

type classicSQLSerialRecord struct {
	Version           int      `json:"version"`
	OrderID           string   `json:"orderId"`
	IssuerFingerprint [32]byte `json:"issuerFingerprint"`
	Serial            string   `json:"serial"`
}

func reservedClassicSQLSerial(serial string) bool {
	return acme.ValidClassicSQLSerial(serial)
}

// NewClassicSQLSerial draws a positive 17-byte serial in the exclusive SQL
// ACME range. The SQL uniqueness index still decides whether it can be used.
func NewClassicSQLSerial() (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	serial := new(big.Int).SetBytes(entropy[:])
	serial.SetBit(serial, 128, 1)
	return serial.String(), nil
}

func classicSQLIntentWire(input acme.ClassicSQLFinalizationIntent) (
	classicSQLIntentRecord, []byte, error,
) {
	var record classicSQLIntentRecord
	if input.CSR == nil {
		return record, nil, errors.New("classic SQL CSR is absent")
	}
	csrInput := input.CSR.RawDER()
	if len(csrInput) == 0 || len(csrInput) > maxClassicSQLCSRDERBytes {
		return record, nil, errors.New("classic SQL CSR exceeds storage limit")
	}
	csrDER := bytes.Clone(csrInput)
	if len(input.OrderID) == 0 ||
		len(input.OrderID) > 255 || len(input.AccountID) == 0 ||
		len(input.AccountID) > 255 || len(input.ProvisionerID) == 0 ||
		len(input.ProvisionerID) > 255 ||
		input.IssuerFingerprint == [32]byte{} ||
		!reservedClassicSQLSerial(input.Serial) ||
		len(input.Owner.ID) != idLen || input.Owner.Generation == 0 ||
		input.Owner.Nonce == [32]byte{} {
		return record, nil, errors.New("invalid classic SQL finalization intent")
	}
	record = classicSQLIntentRecord{
		Version:           2,
		OrderID:           input.OrderID,
		AccountID:         input.AccountID,
		ProvisionerID:     input.ProvisionerID,
		CSRDER:            csrDER,
		CSRHash:           sha256.Sum256(csrDER),
		IssuerFingerprint: input.IssuerFingerprint,
		Serial:            input.Serial,
		OwnerID:           input.Owner.ID,
		OwnerGeneration:   input.Owner.Generation,
		OwnerTokenHash:    sha256.Sum256(input.Owner.Nonce[:]),
	}
	switch csr := input.CSR.(type) {
	case acme.ClassicX509CSR:
		parsed, err := x509.ParseCertificateRequest(csr.DER)
		if err != nil || parsed.CheckSignature() != nil {
			return classicSQLIntentRecord{}, nil,
				errors.New("invalid signed classic X.509 CSR")
		}
		record.CSRKind = "x509"
	case acme.ClassicMixedCSR:
		if _, err := casapi.ParseSignatureRequest(csr.DER, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}); err != nil {
			return classicSQLIntentRecord{}, nil, errors.New("invalid mixed signature request")
		}
		record.CSRKind = "mixed"
	case acme.ClassicCompositeCSR:
		profile, err := csr.Profile.Name()
		if err != nil {
			return classicSQLIntentRecord{}, nil,
				fmt.Errorf("unsupported classic composite profile: %w", err)
		}
		if _, err := casapi.ParseCompositeRequest(csr.DER, csr.Profile,
			composite.DERLimits{
				MaxBytes:    composite.MaxTransportChainDERBytes,
				MaxDepth:    32,
				MaxElements: 10000,
			}); err != nil {
			return classicSQLIntentRecord{}, nil,
				fmt.Errorf("invalid signed composite CSR: %w", err)
		}
		record.CSRKind = "composite"
		record.Profile = profile
	default:
		return classicSQLIntentRecord{}, nil,
			errors.New("unsupported classic SQL CSR variant")
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLIntentRecordBytes {
		return classicSQLIntentRecord{}, nil,
			errors.New("classic SQL finalization intent exceeds storage limit")
	}
	return record, wire, nil
}

func validateClassicSQLIntentRecord(record classicSQLIntentRecord) bool {
	if record.Version != 2 || record.OrderID == "" ||
		record.AccountID == "" || record.ProvisionerID == "" ||
		len(record.CSRDER) == 0 ||
		len(record.CSRDER) > maxClassicSQLCSRDERBytes ||
		sha256.Sum256(record.CSRDER) != record.CSRHash ||
		record.IssuerFingerprint == [32]byte{} ||
		!reservedClassicSQLSerial(record.Serial) ||
		len(record.OwnerID) != idLen || record.OwnerGeneration == 0 ||
		record.OwnerTokenHash == [32]byte{} ||
		record.Outcome != "" &&
			record.Outcome != classicSignerErrorUncertain {
		return false
	}
	switch record.CSRKind {
	case "x509", "mixed":
		return record.Profile == ""
	case "composite":
		_, err := composite.ProfileFromName(record.Profile)
		return err == nil
	default:
		return false
	}
}

// ReserveClassicSQLFinalizationV2 binds the immutable signed CSR, actual
// issuer, serial, owner capability and ready order in one SQL transaction.
// Existing processing orders never acquire another signing claim.
func (db *DB) ReserveClassicSQLFinalizationV2(ctx context.Context,
	input acme.ClassicSQLFinalizationIntent,
) (*acme.Order, [32]byte, error) {
	var empty [32]byte
	if !validClassicSQLContext(db, ctx) {
		return nil, empty, errors.New("classic SQL finalization is unavailable")
	}
	record, intentRaw, err := classicSQLIntentWire(input)
	if err != nil {
		return nil, empty, err
	}
	state, stateRaw, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" || state.OwnerCount == 0 {
		return nil, empty, errors.New("classic SQL finalization barrier blocks signing")
	}
	_, ownerRaw, err := db.checkedClassicSQLOwner(input.Owner)
	if err != nil {
		return nil, empty, err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, empty, errors.New("classic SQL bounded reads are unavailable")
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
	if _, err := db.orderV3Active(); err != nil {
		return nil, empty, err
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil || order == nil || order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		order.Status != acme.StatusReady || order.CertificateID != "" ||
		order.MTC != nil || order.PoP != nil ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return nil, empty, errors.New("classic SQL order is not ready")
	}
	deadline := order.ExpiresAt
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, stateRaw)
	tx.Cmp(classicFinalizationOwnerTable,
		[]byte(record.OwnerID), ownerRaw)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey,
		orderV3CompleteValue)
	indexKey, keyErr := accountOrderIndexKey(order)
	if keyErr != nil {
		return nil, empty, keyErr
	}
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	authzBytes := 0
	for _, id := range order.AuthorizationIDs {
		if id == "" || len(id) > 255 {
			return nil, empty, errors.New("classic SQL authorization ID is invalid")
		}
		wire, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(wire) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return nil, empty, errors.New("classic SQL authorization is unavailable or oversized")
		}
		authzBytes += len(wire)
		var authz dbAuthz
		if json.Unmarshal(wire, &authz) != nil || authz.ID != id ||
			authz.AccountID != record.AccountID ||
			authz.Status != acme.StatusValid || authz.ExpiresAt.IsZero() {
			return nil, empty, errors.New("classic SQL authorization is not valid")
		}
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
		tx.Cmp(authzTable, []byte(id), wire)
	}
	tx.AssertBeforeServerTime(deadline)
	serial := classicSQLSerialRecord{
		Version: 1, OrderID: record.OrderID,
		IssuerFingerprint: record.IssuerFingerprint,
		Serial:            record.Serial,
	}
	serialRaw, err := json.Marshal(serial)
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
	tx.Set(classicFinalizationSerialTable,
		[]byte(record.Serial), serialRaw)
	if err := orderTimeGuardsAfterComparisons(tx); err != nil {
		return nil, empty, err
	}
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, empty, acme.ErrClassicFinalizationPrecondition
		}
		return nil, empty,
			fmt.Errorf("classic SQL finalization reservation is uncertain: %w", err)
	}
	public, err := dbOrderToACME(order)
	return public, sha256.Sum256(intentRaw), err
}
