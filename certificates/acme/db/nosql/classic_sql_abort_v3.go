// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// AbortClassicSQLBeforeSigning closes an intent only when a durable snapshot
// proves that no one-use signing claim or signed result exists and a required
// authorization has become invalid. The intent and serial remain as audit
// tombstones. An unknown Begin outcome never calls this method automatically.
func (db *DB) AbortClassicSQLBeforeSigning(ctx context.Context,
	input acme.ClassicSQLFinalizationIntent, digest [32]byte,
) (*acme.Order, bool, error) {
	if !validClassicSQLContext(db, ctx) || digest == [32]byte{} {
		return nil, false, errors.New("classic SQL signing abort is unavailable")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, false, errors.New("classic SQL signing abort requires v3")
	}
	record, expected, err := classicSQLIntentWire(input)
	if err != nil || digest != sha256.Sum256(expected) {
		return nil, false, errors.New("classic SQL signing abort intent differs")
	}
	intent, intentRaw, err := db.readClassicSQLIntent(record.OrderID)
	if err != nil || intent.Outcome != "" ||
		!bytes.Equal(intentRaw, expected) {
		return nil, false, errors.New("classic SQL signing abort intent changed")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, false, errors.New("bounded classic SQL reads are unavailable")
	}
	for _, table := range [][]byte{
		classicFinalizationStartedTable,
		classicFinalizationResultTable,
	} {
		_, readErr := getter.GetBounded(table, []byte(record.OrderID),
			maxClassicSQLResultRecordBytes)
		if readErr == nil {
			return nil, false, errors.New("classic SQL signing effect may have started")
		}
		if !nosql.IsErrNotFound(readErr) {
			return nil, false, readErr
		}
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil || order == nil || order.Status != acme.StatusProcessing ||
		order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		order.CertificateID != "" || order.MTC != nil || order.PoP != nil ||
		order.ExpiresAt.IsZero() {
		return nil, false, errors.New("classic SQL processing order differs")
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(record.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, false, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != record.AccountID ||
		account.ProvisionerID != record.ProvisionerID {
		return nil, false, errors.New("classic SQL account identity differs")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return nil, false, err
	}
	deniedByState := account.Status != acme.StatusValid
	var expiredDeadline time.Time
	if !now.Before(order.ExpiresAt) {
		expiredDeadline = order.ExpiresAt
	}
	authzSnapshot := make(map[string][]byte, len(order.AuthorizationIDs))
	if len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return nil, false, errors.New("classic SQL authorization set differs")
	}
	for _, id := range order.AuthorizationIDs {
		if !validAccountOrderID(id) {
			return nil, false, errors.New("classic SQL authorization ID is invalid")
		}
		wire, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil {
			return nil, false, readErr
		}
		var authorization dbAuthz
		if json.Unmarshal(wire, &authorization) != nil ||
			authorization.ID != id ||
			authorization.AccountID != record.AccountID ||
			authorization.ExpiresAt.IsZero() {
			return nil, false, errors.New("classic SQL authorization identity differs")
		}
		if authorization.Status != acme.StatusValid {
			deniedByState = true
		}
		if !now.Before(authorization.ExpiresAt) &&
			(expiredDeadline.IsZero() || authorization.ExpiresAt.Before(expiredDeadline)) {
			expiredDeadline = authorization.ExpiresAt
		}
		authzSnapshot[id] = wire
	}
	if !deniedByState && expiredDeadline.IsZero() {
		return nil, false, nil
	}
	state, stateRaw, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" {
		return nil, false, errors.New("classic SQL signing abort is blocked")
	}
	_, ownerRaw, err := db.checkedClassicSQLOwner(input.Owner)
	if err != nil {
		return nil, false, err
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(record.Serial), classicOwnerRecordLimit)
	if err != nil {
		return nil, false, err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.OrderID != record.OrderID ||
		serial.IssuerFingerprint != record.IssuerFingerprint ||
		serial.Serial != record.Serial {
		return nil, false, errors.New("classic SQL serial reservation differs")
	}
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorUnauthorizedType,
		"order authorization ended before signing")
	if err := db.setOrderV3Retention(ctx, next); err != nil {
		return nil, false, err
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, stateRaw)
	tx.Cmp(classicFinalizationOwnerTable,
		[]byte(record.OwnerID), ownerRaw)
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Cmp(classicFinalizationSerialTable,
		[]byte(record.Serial), serialRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationResultTable, []byte(record.OrderID), nil)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return nil, false, err
	}
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	for id, wire := range authzSnapshot {
		tx.Cmp(authzTable, []byte(id), wire)
	}
	if order.Replaces != "" {
		replaced, err := getter.GetBounded(orderReplacementTable,
			[]byte(order.Replaces), maxAccountOrderIDBytes)
		if err != nil || !bytes.Equal(replaced, []byte(order.ID)) {
			return nil, false, errors.New("classic SQL replacement reservation differs")
		}
		tx.Cmp(orderReplacementTable, []byte(order.Replaces), replaced)
	}
	if !deniedByState {
		tx.AssertAtOrAfterServerTime(expiredDeadline)
	}
	if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
		return nil, false, err
	}
	if order.Replaces != "" {
		tx.Del(orderReplacementTable, []byte(order.Replaces))
	}
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return nil, false, nil
		}
		return nil, false, err
	}
	result, err := dbOrderToACME(next)
	return result, err == nil, err
}
