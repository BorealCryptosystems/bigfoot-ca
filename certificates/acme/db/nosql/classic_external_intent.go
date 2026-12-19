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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

type classicExternalIntentRecord struct {
	Version       int      `json:"version"`
	OrderID       string   `json:"orderId"`
	AccountID     string   `json:"accountId"`
	ProvisionerID string   `json:"provisionerId"`
	OperationID   string   `json:"operationId"`
	CSRDER        []byte   `json:"csrDer"`
	CSRHash       [32]byte `json:"csrHash"`
	TrustedRoots  [][]byte `json:"trustedRoots"`
}

func validClassicExternalContext(db *DB, ctx context.Context) bool {
	return db != nil && db.db != nil && db.popSupported &&
		ctx != nil && ctx.Err() == nil
}

// NewClassicExternalOperationID returns a UUIDv4 used as the durable native
// CAS request identity. It is never reused for a different order or CSR.
func NewClassicExternalOperationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6],
		raw[6:8], raw[8:10], raw[10:]), nil
}

func validClassicExternalOperationID(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' ||
		id[18] != '-' || id[23] != '-' || id[14] != '4' ||
		(id[19] != '8' && id[19] != '9' &&
			id[19] != 'a' && id[19] != 'b') {
		return false
	}
	for index := 0; index < len(id); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		c := id[index]
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

func classicExternalOperationKey(id string) []byte {
	return []byte("operation:" + id)
}

func classicExternalIntentWire(input acme.ClassicExternalFinalizationIntent) (
	classicExternalIntentRecord, []byte, error,
) {
	var record classicExternalIntentRecord
	if !validAccountOrderID(input.OrderID) ||
		!validAccountOrderID(input.AccountID) ||
		len(input.ProvisionerID) == 0 || len(input.ProvisionerID) > 255 ||
		!validClassicExternalOperationID(input.OperationID) ||
		len(input.CSRDER) == 0 ||
		len(input.CSRDER) > maxClassicSQLCSRDERBytes ||
		len(input.TrustedRoots) == 0 || len(input.TrustedRoots) > 16 {
		return record, nil, errors.New("invalid external finalization intent")
	}
	csr, err := x509.ParseCertificateRequest(input.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return record, nil, errors.New("invalid signed external CSR")
	}
	record = classicExternalIntentRecord{
		Version: 3, OrderID: input.OrderID,
		AccountID: input.AccountID, ProvisionerID: input.ProvisionerID,
		OperationID:  input.OperationID,
		CSRDER:       bytes.Clone(input.CSRDER),
		CSRHash:      sha256.Sum256(input.CSRDER),
		TrustedRoots: make([][]byte, len(input.TrustedRoots)),
	}
	rootBytes := 0
	for index, der := range input.TrustedRoots {
		rootBytes += len(der)
		if len(der) == 0 || len(der) > 64<<10 ||
			rootBytes > 512<<10 {
			return classicExternalIntentRecord{}, nil,
				errors.New("external roots exceed limit")
		}
		root, parseErr := x509.ParseCertificate(der)
		if parseErr != nil || !bytes.Equal(root.Raw, der) ||
			!root.IsCA || root.CheckSignatureFrom(root) != nil {
			return classicExternalIntentRecord{}, nil,
				errors.New("invalid external trust root")
		}
		record.TrustedRoots[index] = bytes.Clone(der)
	}
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxClassicSQLIntentRecordBytes {
		return classicExternalIntentRecord{}, nil,
			errors.New("external intent exceeds storage limit")
	}
	return record, wire, nil
}

func (db *DB) readClassicExternalIntent(orderID string) (
	classicExternalIntentRecord, []byte, error,
) {
	var record classicExternalIntentRecord
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return record, nil, errors.New("bounded external reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationTable,
		[]byte(orderID), maxClassicSQLIntentRecordBytes)
	if err != nil {
		return record, nil, err
	}
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		record.Version != 3 || record.OrderID != orderID {
		return classicExternalIntentRecord{}, nil,
			errors.New("external intent is invalid")
	}
	input := acme.ClassicExternalFinalizationIntent{
		OrderID: record.OrderID, AccountID: record.AccountID,
		ProvisionerID: record.ProvisionerID,
		OperationID:   record.OperationID,
		CSRDER:        record.CSRDER, TrustedRoots: record.TrustedRoots,
	}
	_, expected, err := classicExternalIntentWire(input)
	if err != nil || !bytes.Equal(expected, raw) ||
		record.CSRHash != sha256.Sum256(record.CSRDER) {
		return classicExternalIntentRecord{}, nil,
			errors.New("external intent differs from signed CSR")
	}
	return record, raw, nil
}

// ReserveClassicExternalFinalization commits the signed CSR, operation and
// trusted roots with ready-to-processing before any native CAS invocation.
func (db *DB) ReserveClassicExternalFinalization(ctx context.Context,
	input acme.ClassicExternalFinalizationIntent,
) (*acme.Order, [32]byte, error) {
	var empty [32]byte
	if !validClassicExternalContext(db, ctx) {
		return nil, empty, errors.New("external finalization unavailable")
	}
	record, intentRaw, err := classicExternalIntentWire(input)
	if err != nil {
		return nil, empty, err
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, empty, errors.New("external finalization requires v3 orders")
	}
	getter := db.db.(boundedPointGetter)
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
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, empty, err
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil || order == nil ||
		order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		order.Status != acme.StatusReady || order.CertificateID != "" ||
		order.MTC != nil || order.PoP != nil ||
		!now.Before(order.ExpiresAt) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return nil, empty, errors.New("external order is not ready")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	deadline := order.ExpiresAt
	authzBytes := 0
	for _, id := range order.AuthorizationIDs {
		if !validAccountOrderID(id) {
			return nil, empty, errors.New("invalid external authorization ID")
		}
		raw, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(raw) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return nil, empty, errors.New("external authorization unavailable")
		}
		authzBytes += len(raw)
		var authz dbAuthz
		if json.Unmarshal(raw, &authz) != nil ||
			authz.ID != id || authz.AccountID != record.AccountID ||
			authz.Status != acme.StatusValid ||
			!now.Before(authz.ExpiresAt) {
			return nil, empty, errors.New("external authorization invalid")
		}
		tx.Cmp(authzTable, []byte(id), raw)
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
	}
	prior := order.clone()
	order.Status = acme.StatusProcessing
	if err := db.transitionOrderV3Tx(tx, prior, order); err != nil {
		return nil, empty, err
	}
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationSerialTable,
		classicExternalOperationKey(record.OperationID), nil)
	tx.Set(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Set(classicFinalizationSerialTable,
		classicExternalOperationKey(record.OperationID), []byte(record.OrderID))
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, empty, err
		}
	}
	if err := db.db.Update(tx); err != nil {
		return nil, empty, fmt.Errorf("external reservation is uncertain: %w", err)
	}
	public, err := dbOrderToACME(order)
	return public, sha256.Sum256(intentRaw), err
}
