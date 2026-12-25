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
	"github.com/smallstep/nosql/database"
)

const maxClassicSQLStartRecordBytes = 512
const classicSQLClaimStartVersion = 2

type classicSQLStartRecord struct {
	Version      int      `json:"version"`
	OrderID      string   `json:"orderId"`
	IntentDigest [32]byte `json:"intentDigest"`
}

func (db *DB) readClassicSQLStart(orderID string) ([]byte, error) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("classic SQL bounded reads are unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationStartedTable,
		[]byte(orderID), maxClassicSQLStartRecordBytes)
	if err != nil {
		return nil, err
	}
	var started classicSQLStartRecord
	if canonicalClassicSQLRecord(raw, &started) != nil ||
		started.Version != classicSQLClaimStartVersion ||
		started.OrderID != orderID ||
		started.IntentDigest == [32]byte{} {
		return nil, errors.New("classic SQL signing start is invalid")
	}
	return raw, nil
}

// BeginClassicSQLSigning commits the one permitted signing start while the
// account and finalizer owner are still active. A retry must never call the
// signer again, even if the first process stopped before receiving its result.
func (db *DB) BeginClassicSQLSigning(ctx context.Context,
	input acme.ClassicSQLFinalizationIntent, intentDigest [32]byte,
) error {
	if !validClassicSQLContext(db, ctx) || intentDigest == [32]byte{} {
		return errors.New("classic SQL signing start is unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return errors.New("classic SQL signing requires the v3 order schema")
	}
	record, expected, err := classicSQLIntentWire(input)
	if err != nil || sha256.Sum256(expected) != intentDigest {
		return errors.New("classic SQL signing intent differs")
	}
	intent, intentRaw, err := db.readClassicSQLIntent(record.OrderID)
	if err != nil || intent.Outcome != "" || !bytes.Equal(intentRaw, expected) {
		return errors.New("classic SQL signing intent is unavailable")
	}
	if _, err := db.readClassicSQLStart(record.OrderID); err == nil {
		return errors.New("classic SQL signing already started")
	} else if !database.IsErrNotFound(err) {
		return err
	}
	state, stateRaw, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" || state.OwnerCount == 0 {
		return errors.New("classic SQL signing is blocked by maintenance")
	}
	_, ownerRaw, err := db.checkedClassicSQLOwner(input.Owner)
	if err != nil {
		return err
	}
	getter := db.db.(boundedPointGetter)
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(record.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != record.AccountID ||
		account.ProvisionerID != record.ProvisionerID ||
		account.Status != acme.StatusValid {
		return acme.ErrAccountKeyInactive
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil || order == nil || order.Status != acme.StatusProcessing ||
		order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		order.CertificateID != "" || order.MTC != nil || order.PoP != nil ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) != len(order.Identifiers) ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return errors.New("classic SQL processing order differs")
	}
	deadline := order.ExpiresAt
	authzSnapshot := make(map[string][]byte, len(order.AuthorizationIDs))
	authzBytes := 0
	for index, id := range order.AuthorizationIDs {
		if _, duplicate := authzSnapshot[id]; duplicate {
			return errors.New("duplicate authorization for ACME order")
		}
		if !validAccountOrderID(id) {
			return errors.New("classic SQL authorization ID is invalid")
		}
		wire, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil || len(wire) >
			maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return errors.New("classic SQL authorization is unavailable or oversized")
		}
		authzBytes += len(wire)
		var authorization dbAuthz
		if json.Unmarshal(wire, &authorization) != nil ||
			authorization.ID != id ||
			authorization.AccountID != record.AccountID ||
			!matchesPoPOrderIdentifier(order.Identifiers[index], &acme.Authorization{
				Identifier: authorization.Identifier,
				Wildcard:   authorization.Wildcard,
			}) {
			return errors.New("classic SQL authorization identity differs")
		}
		if authorization.Status != acme.StatusValid ||
			authorization.ExpiresAt.IsZero() {
			return acme.ErrClassicFinalizationPrecondition
		}
		if authorization.ExpiresAt.Before(deadline) {
			deadline = authorization.ExpiresAt
		}
		authzSnapshot[id] = wire
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(record.Serial), classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != record.OrderID ||
		serial.IssuerFingerprint != record.IssuerFingerprint ||
		serial.Serial != record.Serial {
		return errors.New("classic SQL serial reservation differs")
	}
	start, err := json.Marshal(classicSQLStartRecord{
		Version: classicSQLClaimStartVersion,
		OrderID: record.OrderID, IntentDigest: intentDigest,
	})
	if err != nil || len(start) > maxClassicSQLStartRecordBytes {
		return errors.New("classic SQL signing start exceeds storage limit")
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	if order.Replaces != "" {
		tx.Cmp(orderReplacementTable, []byte(order.Replaces), []byte(order.ID))
	}
	for id, wire := range authzSnapshot {
		tx.Cmp(authzTable, []byte(id), wire)
	}
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, stateRaw)
	tx.Cmp(classicFinalizationOwnerTable,
		[]byte(record.OwnerID), ownerRaw)
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Cmp(classicFinalizationSerialTable,
		[]byte(record.Serial), serialRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationStartedTable, []byte(record.OrderID), nil)
	tx.AssertBeforeServerTime(deadline)
	tx.Set(classicFinalizationStartedTable, []byte(record.OrderID), start)
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return acme.ErrClassicFinalizationPrecondition
		}
		actual, readErr := db.readClassicSQLStart(record.OrderID)
		if readErr == nil && bytes.Equal(actual, start) {
			return nil
		}
		return fmt.Errorf("classic SQL signing start effect is uncertain: %w", err)
	}
	return nil
}
