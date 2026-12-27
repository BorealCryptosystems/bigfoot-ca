// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/smallstep/nosql/database"
)

// claimPoPSQLSigning takes a one-use claim under the same SQL transaction as
// the account, order, authorization, proof, active slot and trace comparisons.
// The SQL clock check follows those comparisons and precedes the trace write.
func (db *DB) claimPoPSQLSigning(ctx context.Context, accountID,
	provisionerID, orderID, token string,
) error {
	if db.popCapacity <= 0 || len(db.popSQLObservedGeneration) == 0 {
		return errors.New("ACME PoP SQL generation is unavailable")
	}
	account, accountRaw, err := db.readPoPAccountForMutation(ctx, accountID)
	if err != nil {
		return err
	}
	if account == nil || account.Status != acme.StatusValid ||
		account.ProvisionerID != provisionerID {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive")
	}
	tx := new(database.Tx)
	comparedBytes := 0
	compare := func(table, key, raw []byte) error {
		if len(raw) == 0 || len(raw) > maxPoPTransactionReadbackBytes-comparedBytes {
			return errors.New("ACME PoP claim comparison budget is exceeded")
		}
		comparedBytes += len(raw)
		tx.Cmp(table, key, raw)
		return nil
	}
	if err := compare(accountTable, []byte(accountID), accountRaw); err != nil {
		return err
	}
	order, err := db.readPoPSQLClaimOrder(ctx, orderID, compare, tx)
	if err != nil {
		return err
	}
	if order.PoP == nil || !order.PoP.Valid() ||
		order.AccountID != accountID || order.ProvisionerID != provisionerID ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.ExpiresAt.IsZero() ||
		!poPAccountMaySign(account, provisionerID, order.PoP) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) != len(order.Identifiers) ||
		len(order.AuthorizationIDs) > acme.MaxPoPIdentifiers {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"PoP order is ineligible for signing")
	}
	traceRaw, err := db.getBoundedContext(ctx, popTraceTable, []byte(orderID), maxPoPTraceBytes)
	if err != nil {
		return fmt.Errorf("read PoP signing trace: %w", err)
	}
	trace, err := decodePoPTrace(orderID, traceRaw)
	if err != nil || !trace.checkDecision(ctx) || !trace.matchesOrder(order) || trace.AccountID != accountID ||
		trace.ProvisionerID != provisionerID ||
		trace.FinalizerID != token || trace.Phase != popTraceReserved {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP signing claim is unavailable")
	}
	if err := compare(popTraceTable, []byte(orderID), traceRaw); err != nil {
		return err
	}
	var proofChallenge *dbChallenge
	var proofChallengeRaw []byte
	var proofAuthorizationID string
	deadline := order.ExpiresAt
	seen := make(map[string]struct{}, len(order.AuthorizationIDs))
	if order.Replaces != "" {
		if err := compare(orderReplacementTable, []byte(order.Replaces), []byte(order.ID)); err != nil {
			return err
		}
	}
	for index, authorizationID := range order.AuthorizationIDs {
		if authorizationID == "" {
			return errors.New("PoP authorization ID is invalid")
		}
		if _, duplicate := seen[authorizationID]; duplicate {
			return errors.New("PoP authorization ID is duplicated")
		}
		seen[authorizationID] = struct{}{}
		authorizationRaw, err := db.getBoundedContext(ctx, authzTable,
			[]byte(authorizationID), maxClassicSQLAuthorizationRecordBytes)
		if err != nil {
			return fmt.Errorf("read PoP authorization: %w", err)
		}
		var authorization dbAuthz
		if json.Unmarshal(authorizationRaw, &authorization) != nil ||
			authorization.ID != authorizationID ||
			authorization.AccountID != accountID ||
			authorization.PoPOrderID != orderID ||
			authorization.Status != acme.StatusValid ||
			!matchesPoPOrderIdentifier(order.Identifiers[index], &acme.Authorization{
				Identifier: authorization.Identifier,
				Wildcard:   authorization.Wildcard,
			}) ||
			!authorization.ExpiresAt.Equal(order.ExpiresAt) {
			return acme.NewError(acme.ErrorOrderNotReadyType,
				"PoP order authorizations are incomplete")
		}
		if err := compare(authzTable, []byte(authorizationID),
			authorizationRaw); err != nil {
			return err
		}
		if authorization.Identifier.Type != acme.PoP {
			continue
		}
		if proofChallenge != nil || len(authorization.ChallengeIDs) != 1 {
			return errors.New("PoP proof authorization is ambiguous")
		}
		proofAuthorizationID = authorizationID
		proofChallengeRaw, err = db.getBoundedContext(ctx, challengeTable,
			[]byte(authorization.ChallengeIDs[0]), maxACMEChallengeRecordBytes)
		if err != nil {
			return fmt.Errorf("read PoP proof challenge: %w", err)
		}
		proofChallenge = new(dbChallenge)
		if json.Unmarshal(proofChallengeRaw, proofChallenge) != nil ||
			proofChallenge.ID != authorization.ChallengeIDs[0] ||
			proofChallenge.AccountID != accountID ||
			proofChallenge.PoPOrderID != orderID ||
			proofChallenge.PoPAuthzID != authorizationID ||
			proofChallenge.Type != acme.POP01 ||
			proofChallenge.Status != acme.StatusValid ||
			len(proofChallenge.PoPVerifier) != 0 ||
			proofChallenge.PoPSlot != trace.Slot {
			return errors.New("PoP proof challenge is inconsistent")
		}
	}
	if proofChallenge == nil || proofAuthorizationID == "" ||
		trace.Slot < 0 || trace.Slot >= db.popCapacity {
		return errors.New("PoP proof challenge is missing")
	}
	if err := compare(challengeTable, []byte(proofChallenge.ID),
		proofChallengeRaw); err != nil {
		return err
	}
	slotKey := popSlotKey(trace.Slot)
	slotRaw, err := db.getBoundedContext(ctx, popActiveTable, slotKey, 512)
	if err != nil {
		return fmt.Errorf("read PoP active slot: %w", err)
	}
	var slot popActiveRef
	if json.Unmarshal(slotRaw, &slot) != nil || slot.Version != 1 ||
		slot.OrderID != orderID || slot.ChallengeID != proofChallenge.ID ||
		!slot.ExpiresAt.Equal(order.ExpiresAt) {
		return errors.New("PoP active slot is inconsistent")
	}
	if err := compare(popActiveTable, slotKey, slotRaw); err != nil {
		return err
	}
	accountSlots, err := db.readPoPAccountSlotsContext(ctx, accountID, db.popCapacity)
	if err != nil {
		return err
	}
	accountSlotLimit := db.popAccountCapacity
	if accountSlotLimit == 0 {
		accountSlotLimit = config.MaxPoPAccountOrders
	}
	accountSlotRaw, err := db.getBoundedContext(ctx, popAccountActiveTable,
		[]byte(accountID), accountSlotLimit*(2*idLen+80))
	if err != nil {
		return fmt.Errorf("read PoP account active slots: %w", err)
	}
	var comparedSlots []popAccountRef
	if json.Unmarshal(accountSlotRaw, &comparedSlots) != nil ||
		!slices.Equal(comparedSlots, accountSlots) ||
		!slices.Contains(comparedSlots, popAccountRef{
			Slot: trace.Slot, OrderID: orderID,
			ChallengeID: proofChallenge.ID,
		}) {
		return errors.New("PoP account slot binding is inconsistent")
	}
	if err := compare(popAccountActiveTable, []byte(accountID),
		accountSlotRaw); err != nil {
		return err
	}
	claimTime, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	if !claimTime.Before(deadline) {
		return acme.NewError(acme.ErrorOrderNotReadyType,
			"PoP order is expired")
	}
	trace.Phase = popTraceEngaged
	trace.Engaged = true
	trace.UpdatedAt = claimTime.UTC()
	encoded, err := json.Marshal(trace)
	if err != nil || len(encoded) > maxPoPTraceBytes {
		return errors.New("PoP signing trace exceeds its bound")
	}
	if err := db.fencePoPRevisionContext(ctx, tx, trace); err != nil {
		return err
	}
	if err := trace.compareSerial(tx); err != nil {
		return err
	}
	tx.Set(popTraceTable, []byte(orderID), encoded)
	return db.updatePoPBeforeSigningContext(ctx, tx, deadline)
}

func (db *DB) readPoPSQLClaimOrder(ctx context.Context, orderID string,
	compare func(table, key, raw []byte) error, tx *database.Tx,
) (*dbOrder, error) {
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, err
	}
	order, err := db.getPoPDBOrder(ctx, orderID)
	if err != nil {
		return nil, err
	}
	if len(order.coreRaw) == 0 || len(order.stateRaw) == 0 ||
		len(order.indexRaw) == 0 {
		return nil, errors.New("PoP order v3 snapshot is incomplete")
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	for _, record := range []struct {
		table []byte
		key   []byte
		raw   []byte
	}{
		{orderCoreV3Table, []byte(orderID), order.coreRaw},
		{orderStateV3Table, []byte(orderID), order.stateRaw},
	} {
		if err := compare(record.table, record.key, record.raw); err != nil {
			return nil, err
		}
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return nil, err
	}
	if err := compare(accountOrderPageV3Table, indexKey,
		order.indexRaw); err != nil {
		return nil, err
	}
	proofRaw, err := db.getBoundedContext(ctx, orderV3ProofReservationTable,
		[]byte(orderID), maxOrderV3QuotaRecordBytes)
	if err != nil {
		return nil, fmt.Errorf("read PoP order proof reservation: %w", err)
	}
	if _, err := readOrderV3ProofReservation(proofRaw, order); err != nil {
		return nil, err
	}
	if err := compare(orderV3ProofReservationTable,
		[]byte(orderID), proofRaw); err != nil {
		return nil, err
	}
	return order, nil
}
