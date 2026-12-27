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
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var orderV3CleanupCursorKey = []byte("order-cleanup-cursor")

// CleanupRetainedOrdersV3 examines at most limit index rows. Only a terminal
// order past its fixed retainUntil can be removed. Shared SQL also requires
// a post-commit retention anchor. Certificates, issuer
// records and replay protections remain in their own stores. Proven terminal
// finalization rows are removed with the order; uncertain rows hold it.
// Unreferenced detail versions must be reclaimed first;
// otherwise the order is revisited on the next cursor cycle.
func (db *DB) CleanupRetainedOrdersV3(ctx context.Context,
	limit int,
) (int, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if db == nil || ctx == nil ||
		limit < 1 || limit > 64 {
		return 0, errors.New("invalid ACME order cleanup request")
	}
	active, err := db.orderV3ActiveContext(ctx)
	if err != nil {
		return 0, fmt.Errorf("ACME maintenance schema is unavailable: %w", err)
	}
	if !active {
		return 0, errors.New("ACME order cleanup requires active v3 schema")
	}
	cursor, err := db.boundedValue(orderV3MetaTable,
		orderV3CleanupCursorKey, 255)
	if nosql.IsErrNotFound(err) {
		cursor = nil
	} else if err != nil || len(cursor) == 0 || len(cursor) > 255 {
		return 0, errors.New("invalid ACME order cleanup cursor")
	}
	page, err := db.boundedPage(ctx, accountOrderPageV3Table,
		cursor, maxOrderV3IndexBytes)
	if err != nil {
		return 0, err
	}
	if len(page) == 0 {
		if cursor != nil {
			tx := new(database.Tx)
			tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
			tx.Cmp(orderV3MetaTable, orderV3CleanupCursorKey, cursor)
			tx.Del(orderV3MetaTable, orderV3CleanupCursorKey)
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			return 0, db.db.Update(tx)
		}
		return 0, nil
	}
	if limit > len(page) {
		limit = len(page)
	}
	for i := 0; i < limit; i++ {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := db.cleanupOneRetainedOrderV3(ctx,
			cursor, page[i]); err != nil {
			return i, err
		}
		cursor = bytes.Clone(page[i].Key)
	}
	return limit, nil
}

func (db *DB) cleanupOneRetainedOrderV3(ctx context.Context,
	cursor []byte, entry *database.Entry,
) error {
	if entry == nil {
		return errors.New("invalid ACME order cleanup index")
	}
	index, err := decodeOrderIndexV3(entry.Value)
	if err != nil {
		return err
	}
	order, err := db.loadOrderV3(ctx, index.OrderID)
	if err != nil {
		return err
	}
	if db.sqlShared && order.MTC != nil {
		owner, ok := db.db.(*authoritydb.DB)
		if !ok || owner == nil ||
			owner.AuthorityFenceHealth() != nil {
			return errors.New("MTC SQL cleanup requires its active authority fence")
		}
	}
	key, err := accountOrderIndexKey(order)
	if err != nil || !bytes.Equal(key, entry.Key) ||
		!bytes.Equal(order.indexRaw, entry.Value) {
		return errors.New("ACME order cleanup index differs from state")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderV3MetaTable, orderV3CleanupCursorKey, cursor)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, key, order.indexRaw)
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	openOrder := order.Status == acme.StatusPending ||
		order.Status == acme.StatusReady
	expired := !now.Before(order.ExpiresAt)
	var deactivatedAccount []byte
	if openOrder && !expired && order.PoP == nil {
		deactivatedAccount, err = db.getDeactivatedOrderAccount(order.AccountID)
		if err != nil {
			return err
		}
	}
	if openOrder && order.PoP == nil &&
		(expired || deactivatedAccount != nil) {
		if deactivatedAccount != nil {
			tx.Cmp(accountTable, []byte(order.AccountID),
				deactivatedAccount)
		} else if db.sqlShared {
			tx.AssertAtOrAfterServerTime(order.ExpiresAt)
		}
		if err := db.reserveNoClassicOrSLHIntent(tx, order.ID); err != nil {
			return err
		}
		next := order.clone()
		next.Status = acme.StatusInvalid
		if deactivatedAccount != nil {
			next.Error = acme.NewError(acme.ErrorUnauthorizedType,
				"ACME account was deactivated")
		} else {
			next.Error = acme.NewError(acme.ErrorMalformedType,
				"order has expired")
		}
		if err := db.setOrderV3Retention(ctx, next); err != nil {
			return err
		}
		if err := db.transitionOrderV3Tx(tx, order, next); err != nil {
			return err
		}

	}
	if order.Status == acme.StatusValid ||
		order.Status == acme.StatusInvalid {
		var anchorKey, anchorRaw []byte
		var anchorDeadline time.Time
		anchorReady := true
		if db.sqlShared {
			anchorKey, anchorRaw, anchorDeadline, anchorReady, err =
				db.reserveOrderV3RetentionAnchor(ctx, tx, order, now)
			if err != nil {
				return err
			}
		}
		if anchorReady && order.retainUntil != nil &&
			!now.Before(*order.retainUntil) &&
			(!db.sqlShared || !now.Before(anchorDeadline)) {
			eligible, deadline, err := db.retainedOrderV3CanDelete(ctx,
				order, now)
			if err != nil {
				return err
			}
			if eligible {
				start := len(tx.Operations)
				if db.sqlShared {
					if anchorDeadline.After(deadline) {
						deadline = anchorDeadline
					}
					tx.Cmp(orderV3MetaTable, anchorKey, anchorRaw)
					tx.AssertAtOrAfterServerTime(deadline)
				}
				deleted, err := db.deleteRetainedOrderV3Tx(ctx, tx, order, key)
				if err != nil {
					return err
				}
				if !deleted {
					tx.Operations = tx.Operations[:start]
				} else if db.sqlShared {
					tx.Del(orderV3MetaTable, anchorKey)
				}
			}
		}
	}
	tx.Set(orderV3MetaTable, orderV3CleanupCursorKey, entry.Key)
	if err := normalizeOrderV3CleanupTx(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return db.db.Update(tx)
}

// getDeactivatedOrderAccount returns exact account bytes for a transaction
// comparison. The account status is authoritative even while an order index
// awaits the next bounded maintenance pass.
func (db *DB) getDeactivatedOrderAccount(accountID string) ([]byte, error) {
	if !validAccountOrderID(accountID) {
		return nil, errors.New("invalid ACME order account identity")
	}
	wire, err := db.getPoPBounded(accountTable, []byte(accountID),
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, errors.New("ACME order account is unavailable")
	}
	var account dbAccount
	if json.Unmarshal(wire, &account) != nil || account.ID != accountID {
		return nil, errors.New("ACME order account is invalid")
	}
	switch account.Status {
	case acme.StatusDeactivated:
		return wire, nil
	case acme.StatusValid:
		return nil, nil
	default:
		return nil, errors.New("ACME order account status is invalid")
	}
}

// normalizeOrderV3CleanupTx checks the complete operation set, then acquires
// every comparison before sampling SQL time and performing any mutation. The
// original relative order of writes and deletes is preserved.
func normalizeOrderV3CleanupTx(tx *database.Tx) error {
	if tx == nil {
		return errors.New("ACME order cleanup transaction is unavailable")
	}
	operations := tx.Operations
	for _, operation := range operations {
		if operation == nil {
			return errors.New("ACME order cleanup has a nil operation")
		}
		switch operation.Cmd {
		case database.CmpOrRollback, database.BeforeServerTime,
			database.AtOrAfterServerTime, database.Set, database.Delete:
		default:
			return errors.New("unsupported ACME order cleanup operation")
		}
	}
	tx.Operations = nil
	for _, operation := range operations {
		if operation.Cmd == database.CmpOrRollback {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	for _, operation := range operations {
		if operation.Cmd == database.BeforeServerTime ||
			operation.Cmd == database.AtOrAfterServerTime {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	for _, operation := range operations {
		if operation.Cmd == database.Set || operation.Cmd == database.Delete {
			tx.Operations = append(tx.Operations, operation)
		}
	}
	return nil
}

func (db *DB) reserveNoClassicOrSLHIntent(tx *database.Tx,
	orderID string,
) error {
	return db.reserveNoClassicOrSLHIntentContext(context.Background(), tx, orderID)
}

func (db *DB) reserveNoClassicOrSLHIntentContext(ctx context.Context, tx *database.Tx,
	orderID string,
) error {
	if tx == nil {
		return errors.New("ACME intent reservation is unavailable")
	}
	if err := db.ensureNoClassicOrSLHIntentContext(ctx, orderID); err != nil {
		return err
	}
	for _, table := range [][]byte{
		classicFinalizationTable, slhFinalizationTable,
	} {
		tx.Cmp(table, []byte(orderID), nil)
	}
	return nil
}

func (db *DB) ensureNoClassicOrSLHIntent(orderID string) error {
	return db.ensureNoClassicOrSLHIntentContext(context.Background(), orderID)
}

func (db *DB) ensureNoClassicOrSLHIntentContext(ctx context.Context, orderID string) error {
	getter := contextBoundedPointView{
		ctx:   ctx,
		store: db,
	}
	for _, table := range [][]byte{
		classicFinalizationTable, slhFinalizationTable,
	} {
		_, err := getter.GetBounded(table, []byte(orderID),
			maxClassicSQLIntentRecordBytes)
		if err == nil {
			return errors.New("expired ACME order has a signing intent")
		}
		if !nosql.IsErrNotFound(err) {
			return err
		}
	}
	return nil
}

func (db *DB) retainedOrderV3CanDelete(ctx context.Context,
	order *dbOrder, now time.Time,
) (bool, time.Time, error) {
	if order.retainUntil == nil {
		return false, time.Time{}, errors.New("ACME order retention is unavailable")
	}
	if db.sqlShared && order.Status == acme.StatusInvalid &&
		order.MTC != nil {
		engaged, err := db.mtcOrderEngagementPresent(order.ID)
		if err != nil || engaged {
			return false, *order.retainUntil, err
		}
	}
	if db.sqlShared && order.Status == acme.StatusInvalid &&
		order.MTC == nil && order.PoP == nil {
		_, _, err := db.readClassicExternalIntent(order.ID)
		if err == nil {
			return false, *order.retainUntil, nil
		}
		if !nosql.IsErrNotFound(err) {
			return false, *order.retainUntil, err
		}
	}
	if order.Replaces == "" {
		return true, *order.retainUntil, nil
	}
	if order.Status == acme.StatusInvalid {
		// An invalid order still owning the link may have an uncertain
		// effect. Retain its evidence until explicit reconciliation.
		getter, ok := db.db.(boundedPointGetter)
		if !ok {
			return false, time.Time{}, errors.New("bounded replacement reads are unavailable")
		}
		owner, err := getter.GetBounded(orderReplacementTable, []byte(order.Replaces), maxAccountOrderIDBytes)
		if nosql.IsErrNotFound(err) {
			return true, *order.retainUntil, nil
		}
		if err != nil || !validAccountOrderID(string(owner)) {
			return false, time.Time{}, errors.New("invalid replacement owner")
		}
		return string(owner) != order.ID, *order.retainUntil, nil
	}
	aki, serial, err := acme.ParseARIIdentifier(order.Replaces)
	if err != nil || len(aki) == 0 || serial == nil {
		return false, time.Time{}, errors.New("replacement predecessor ID is invalid")
	}
	predecessor, err := db.GetCertificateBySerial(ctx, serial.String())
	if err != nil || predecessor == nil || predecessor.Leaf == nil {
		return false, time.Time{}, errors.New("replacement predecessor is unavailable")
	}
	identifier, err := acme.ARIIdentifier(predecessor.Leaf)
	if err != nil || identifier != order.Replaces {
		return false, time.Time{}, errors.New("replacement predecessor differs")
	}
	// The reservation remains until the predecessor can no longer be
	// renewed and its public renewal history has passed retention.
	deadline := predecessor.Leaf.NotAfter.Add(defaultOrderV3Retention)
	if order.retainUntil.After(deadline) {
		deadline = *order.retainUntil
	}
	return !now.Before(deadline), deadline, nil
}

func (db *DB) deleteRetainedOrderV3Tx(ctx context.Context, tx *database.Tx,
	order *dbOrder, indexKey []byte,
) (bool, error) {
	if tx == nil || order == nil || len(order.coreRaw) == 0 ||
		len(order.stateRaw) == 0 || len(order.indexRaw) == 0 {
		return false, errors.New("invalid ACME order deletion snapshot")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return false, errors.New("bounded ACME order deletion reads unavailable")
	}
	if db.sqlShared && order.MTC != nil {
		reconciled, err := db.reserveMTCReconciledForCleanup(ctx, tx, order)
		if err != nil || !reconciled {
			return false, err
		}
	}
	storedBytes := len(order.ID)*2 + len(indexKey) +
		len(order.coreRaw) + len(order.stateRaw) + len(order.indexRaw)
	var state orderStateV3
	if canonicalOrderJSON(order.stateRaw, &state,
		maxOrderV3StateBytes) != nil {
		return false, errors.New("invalid ACME order deletion state")
	}
	type currentDetail struct {
		table []byte
		key   []byte
		value []byte
	}
	var currentDetails []currentDetail
	for _, detail := range []struct {
		table []byte
		hash  *[32]byte
	}{
		{orderLifecycleV3Table, state.LifecycleHash},
		{orderProblemV3Table, state.ProblemHash},
	} {
		value, key, ready, err := db.orderV3CurrentDetailForDelete(
			order.ID, detail.table, detail.hash)
		if err != nil {
			return false, err
		}
		if !ready {
			return false, nil
		}
		if key != nil {
			currentDetails = append(currentDetails, currentDetail{
				table: detail.table, key: key, value: value,
			})
		}
	}
	for _, detail := range currentDetails {
		tx.Cmp(detail.table, detail.key, detail.value)
		tx.Del(detail.table, detail.key)
		storedBytes += len(detail.key) + len(detail.value)
	}
	for _, authzID := range order.AuthorizationIDs {
		wire, err := getter.GetBounded(authorizationOrderV3Table,
			[]byte(authzID), maxAuthorizationOrderValueBytes)
		var ref authorizationOrderRef
		if err != nil || canonicalOrderJSON(wire, &ref,
			maxAuthorizationOrderValueBytes) != nil ||
			ref.Version != 3 || ref.OrderID != order.ID ||
			ref.AccountID != order.AccountID ||
			ref.ProvisionerID != order.ProvisionerID {
			return false, errors.New("ACME authorization deletion binding differs")
		}
		tx.Cmp(authorizationOrderV3Table, []byte(authzID), wire)
		tx.Del(authorizationOrderV3Table, []byte(authzID))
		storedBytes += len(authzID) + len(wire)
	}
	if order.Replaces != "" {
		replaced, err := getter.GetBounded(orderReplacementTable,
			[]byte(order.Replaces), maxAccountOrderIDBytes)
		if order.Status == acme.StatusInvalid {
			if nosql.IsErrNotFound(err) {
				replaced = nil
			} else if err != nil || !validAccountOrderID(string(replaced)) || string(replaced) == order.ID {
				return false, errors.New("replacement is not proven released")
			}
			// This order owns no reservation. Do not delete the successor's link.
			tx.Cmp(orderReplacementTable, []byte(order.Replaces), replaced)
			replaced = nil
		} else if err != nil || !bytes.Equal(replaced, []byte(order.ID)) {
			return false, errors.New("replacement deletion binding differs")
		}
		if replaced != nil {
			tx.Cmp(orderReplacementTable, []byte(order.Replaces), replaced)
			tx.Del(orderReplacementTable, []byte(order.Replaces))
		}
	}
	proofCharge, ready, err := db.deleteRetainedOrderV3ProofTx(
		ctx, tx, order, getter)
	if err != nil {
		return false, err
	}
	if !ready {
		return false, nil
	}
	storedBytes += int(proofCharge)
	if err := db.updateOrderV3QuotaTx(tx, order, 0,
		-int64(storedBytes), false, false); err != nil {
		return false, err
	}
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Del(orderCoreV3Table, []byte(order.ID))
	tx.Del(orderStateV3Table, []byte(order.ID))
	tx.Del(accountOrderPageV3Table, indexKey)
	return true, nil
}

// If another detail version still exists, leave the order intact and let
// CleanupOrderV3OrphanDetails reclaim that version on its bounded pass.
func (db *DB) orderV3CurrentDetailForDelete(orderID string,
	table []byte, digest *[32]byte,
) ([]byte, []byte, bool, error) {
	prefix := []byte(orderID + "|")
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return nil, nil, false,
			errors.New("bounded ACME detail paging is unavailable")
	}
	page, err := pager.ListPage(table, prefix, 2,
		maxOrderV3DetailBytes)
	if err != nil {
		return nil, nil, false, err
	}
	var expectedKey []byte
	if digest != nil {
		expectedKey, err = orderV3DetailKey(orderID, *digest)
		if err != nil {
			return nil, nil, false, err
		}
	}
	matching := 0
	var value []byte
	for _, entry := range page {
		if entry == nil || len(entry.Key) == 0 {
			return nil, nil, false, errors.New("invalid ACME detail page")
		}
		if !bytes.HasPrefix(entry.Key, prefix) {
			break
		}
		if !bytes.Equal(entry.Key, expectedKey) {
			return nil, nil, false, nil
		}
		matching++
		value = entry.Value
	}
	if digest == nil {
		return nil, nil, true, nil
	}
	if matching != 1 || len(value) == 0 ||
		sha256.Sum256(value) != *digest {
		return nil, nil, false, errors.New("current ACME detail is unavailable")
	}
	return value, expectedKey, true, nil
}
