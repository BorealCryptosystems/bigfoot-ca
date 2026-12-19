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
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// CompleteWireChallenge persists the verified claims and the valid challenge
// together. The order, authorization, account and index are compared in the
// same transaction, so a binding change cannot detach the token from its
// challenge between validation and storage.
func (db *DB) CompleteWireChallenge(ctx context.Context,
	challenge *acme.Challenge, provisionerID, orderID string,
	claims map[string]any,
) error {
	if db == nil || db.db == nil || ctx == nil || ctx.Err() != nil ||
		challenge == nil || challenge.Status != acme.StatusValid ||
		challenge.ValidatedAt == "" || challenge.Error != nil ||
		!validAccountOrderID(challenge.ID) ||
		!validAccountOrderID(challenge.AuthorizationID) ||
		!validAccountOrderID(challenge.AccountID) ||
		!validAccountOrderID(orderID) ||
		!validAccountOrderProvisionerID(provisionerID) || claims == nil ||
		(challenge.Type != acme.WIREOIDC01 &&
			challenge.Type != acme.WIREDPOP01) {
		return errors.New("invalid Wire challenge completion")
	}
	if _, err := time.Parse(time.RFC3339, challenge.ValidatedAt); err != nil {
		return errors.New("invalid Wire challenge validation time")
	}
	boundOrder, err := db.ResolveOrderByAuthorization(ctx,
		challenge.AuthorizationID, challenge.ID, challenge.AccountID,
		provisionerID)
	if err != nil || boundOrder != orderID {
		return errors.New("Wire challenge order binding changed")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("Wire challenge store requires bounded reads")
	}
	challengeKey := []byte(challenge.ID)
	oldChallenge, err := getter.GetBounded(challengeTable, challengeKey,
		maxACMEChallengeRecordBytes)
	if err != nil {
		return fmt.Errorf("read Wire challenge: %w", err)
	}
	var stored dbChallenge
	if json.Unmarshal(oldChallenge, &stored) != nil ||
		stored.ID != challenge.ID || stored.AccountID != challenge.AccountID ||
		stored.Type != challenge.Type || stored.Status != acme.StatusPending ||
		stored.Token != challenge.Token || stored.Value != challenge.Value ||
		stored.PoPOrderID != "" {
		return errors.New("Wire challenge changed before completion")
	}
	authzKey := []byte(challenge.AuthorizationID)
	authzWire, err := getter.GetBounded(authzTable, authzKey,
		maxClassicSQLAuthorizationRecordBytes)
	if err != nil {
		return fmt.Errorf("read Wire authorization: %w", err)
	}
	var authz dbAuthz
	if json.Unmarshal(authzWire, &authz) != nil ||
		authz.ID != challenge.AuthorizationID ||
		authz.AccountID != challenge.AccountID ||
		authz.Status != acme.StatusPending ||
		!slices.Contains(authz.ChallengeIDs, challenge.ID) {
		return errors.New("Wire authorization binding changed")
	}
	accountKey := []byte(challenge.AccountID)
	accountWire, err := getter.GetBounded(accountTable, accountKey,
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return fmt.Errorf("read Wire account: %w", err)
	}
	var account dbAccount
	if json.Unmarshal(accountWire, &account) != nil ||
		account.ID != challenge.AccountID ||
		account.ProvisionerID != provisionerID ||
		account.Status != acme.StatusValid {
		return errors.New("Wire account is unavailable")
	}
	if _, err := db.orderV3Active(); err != nil {
		return err
	}
	refWire, err := getter.GetBounded(authorizationOrderV3Table, authzKey,
		maxAuthorizationOrderValueBytes)
	if err != nil {
		return fmt.Errorf("read Wire order reference: %w", err)
	}
	var ref authorizationOrderRef
	if json.Unmarshal(refWire, &ref) != nil || ref.Version != 3 ||
		ref.AccountID != challenge.AccountID ||
		ref.ProvisionerID != provisionerID || ref.OrderID != orderID {
		return errors.New("Wire order reference changed")
	}
	orderWire, err := getter.GetBounded(orderCoreV3Table, []byte(orderID),
		maxOrderV3CoreBytes)
	if err != nil {
		return fmt.Errorf("read Wire order: %w", err)
	}
	var core orderCoreV3
	if canonicalOrderJSON(orderWire, &core, maxOrderV3CoreBytes) != nil ||
		core.Version != 3 || core.ID != orderID ||
		core.AccountID != challenge.AccountID ||
		core.ProvisionerID != provisionerID ||
		!slices.Contains(core.AuthorizationIDs, challenge.AuthorizationID) {
		return errors.New("Wire order core binding is invalid")
	}
	stateWire, err := getter.GetBounded(orderStateV3Table,
		[]byte(orderID), maxOrderV3StateBytes)
	if err != nil {
		return fmt.Errorf("read Wire order state: %w", err)
	}
	var state orderStateV3
	if canonicalOrderJSON(stateWire, &state, maxOrderV3StateBytes) != nil ||
		state.Version != 3 || state.CoreHash != sha256.Sum256(orderWire) ||
		state.Status != acme.StatusPending {
		return errors.New("Wire order state is invalid")
	}
	newChallenge := stored.clone()
	newChallenge.Status = acme.StatusValid
	newChallenge.Error = nil
	newChallenge.ValidatedAt = challenge.ValidatedAt
	newChallengeWire, err := json.Marshal(newChallenge)
	if err != nil || len(newChallengeWire) > maxACMEChallengeRecordBytes {
		return errors.New("Wire challenge exceeds stored size limit")
	}
	content, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("encode Wire claims: %w", err)
	}
	tokenTable := wireOidcTokenTable
	var tokenWire []byte
	if challenge.Type == acme.WIREOIDC01 {
		tokenWire, err = json.Marshal(&dbOidcToken{
			ID: orderID, Content: content, CreatedAt: clock.Now(),
		})
	} else {
		tokenTable = wireDpopTokenTable
		tokenWire, err = json.Marshal(&dbDpopToken{
			ID: orderID, Content: content, CreatedAt: clock.Now(),
		})
	}
	if err != nil || len(tokenWire) > maxWireTokenRecordBytes {
		return errors.New("Wire token capacity exceeded")
	}
	if _, err := getter.GetBounded(tokenTable, []byte(orderID),
		maxWireTokenRecordBytes); err == nil {
		return errors.New("Wire token already exists")
	} else if !nosql.IsErrNotFound(err) {
		return fmt.Errorf("read Wire token slot: %w", err)
	}
	tx := new(database.Tx)
	tx.Cmp(challengeTable, challengeKey, oldChallenge)
	tx.Cmp(authzTable, authzKey, authzWire)
	tx.Cmp(accountTable, accountKey, accountWire)
	tx.Cmp(authorizationOrderV3Table, authzKey, refWire)
	tx.Cmp(orderCoreV3Table, []byte(orderID), orderWire)
	tx.Cmp(orderStateV3Table, []byte(orderID), stateWire)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey,
		orderV3CompleteValue)
	tx.Cmp(tokenTable, []byte(orderID), nil)
	tx.Set(tokenTable, []byte(orderID), tokenWire)
	tx.Set(challengeTable, challengeKey, newChallengeWire)
	if err := db.db.Update(tx); err != nil {
		storedChallenge, challengeErr := getter.GetBounded(challengeTable,
			challengeKey, maxACMEChallengeRecordBytes)
		storedToken, tokenErr := getter.GetBounded(tokenTable,
			[]byte(orderID), maxWireTokenRecordBytes)
		if challengeErr == nil && tokenErr == nil &&
			bytes.Equal(storedChallenge, newChallengeWire) &&
			bytes.Equal(storedToken, tokenWire) {
			return nil
		}
		return fmt.Errorf("Wire challenge completion outcome is uncertain: %w", err)
	}
	return nil
}
