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
// challenge between validation and storage. Cancellation is propagated to storage.
// After an update error, only an exact, successful read of both durable records
// confirms completion; failed observations preserve their causes without replay.
func (db *DB) CompleteWireChallenge(ctx context.Context,
	challenge *acme.Challenge, provisionerID, orderID string,
	claims map[string]any,
) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if db == nil || db.db == nil || ctx == nil ||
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
	if err != nil {
		return fmt.Errorf("resolve Wire challenge order: %w", err)
	}
	if boundOrder != orderID {
		return errors.New("Wire challenge order binding changed")
	}
	challengeKey := []byte(challenge.ID)
	oldChallenge, err := db.getBoundedContext(ctx, challengeTable, challengeKey,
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
	authzWire, err := db.getBoundedContext(ctx, authzTable, authzKey,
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
	accountWire, err := db.getBoundedContext(ctx, accountTable, accountKey,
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
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return err
	}
	refWire, err := db.getBoundedContext(ctx, authorizationOrderV3Table, authzKey,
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
	orderWire, err := db.getBoundedContext(ctx, orderCoreV3Table, []byte(orderID),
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
	stateWire, err := db.getBoundedContext(ctx, orderStateV3Table,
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
			ID:        orderID,
			Content:   content,
			CreatedAt: clock.Now(),
		})
	} else {
		tokenTable = wireDpopTokenTable
		tokenWire, err = json.Marshal(&dbDpopToken{
			ID:        orderID,
			Content:   content,
			CreatedAt: clock.Now(),
		})
	}
	if err != nil || len(tokenWire) > maxWireTokenRecordBytes {
		return errors.New("Wire token capacity exceeded")
	}
	if _, err := db.getBoundedContext(ctx, tokenTable, []byte(orderID),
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
	if err := db.updateContext(ctx, tx); err != nil {
		storedChallenge, challengeErr := db.getBoundedContext(ctx, challengeTable,
			challengeKey, maxACMEChallengeRecordBytes)
		storedToken, tokenErr := db.getBoundedContext(ctx, tokenTable,
			[]byte(orderID), maxWireTokenRecordBytes)
		if challengeErr == nil && tokenErr == nil &&
			bytes.Equal(storedChallenge, newChallengeWire) &&
			bytes.Equal(storedToken, tokenWire) {
			return nil
		}
		// Missing records are an unconfirmed outcome, not a replacement for the
		// write error. Native read failures and cancellation remain diagnostic causes.
		for _, observationErr := range []error{challengeErr, tokenErr} {
			if observationErr != nil && !nosql.IsErrNotFound(observationErr) {
				err = errors.Join(err, observationErr)
			}
		}
		return fmt.Errorf("Wire challenge completion outcome is uncertain: %w", err)
	}
	return nil
}
