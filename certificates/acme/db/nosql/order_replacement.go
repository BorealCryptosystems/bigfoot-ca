// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

const maxReplacementAuthorizations = acme.MaxOrderIdentifiers
const maxReplacementTransactionBytes = 1 << 20
const maxReplacementChallengesPerAuthorization = 8
const maxReplacementFieldBytes = 4096

// CreateOrderReplacing writes the order, authorizations, challenges and
// predecessor reservation together. The caller must validate replacesID.
func (db *DB) CreateOrderReplacing(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, replacesID string,
) error {
	if replacesID == "" {
		return acme.NewError(acme.ErrorMalformedType, "missing replacement identifier")
	}
	return db.createWithAuthorizations(ctx, order, authorizations, replacesID)
}

// CreateBoundOrder stores the initial issuer assignment, active account,
// challenges, authorization rows, order and indexes in a single transaction.
// Only the trusted issuer-selection callback provides the assignment.
func (db *DB) CreateBoundOrder(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization,
) error {
	if order == nil || order.Assignment == nil || !order.Assignment.Valid() {
		return acme.NewErrorISE("missing ACME issuer assignment")
	}
	return db.createWithAuthorizations(ctx, order, authorizations, "")
}

func (db *DB) createWithAuthorizations(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, replacesID string,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if db == nil || db.db == nil || ctx == nil ||
		order == nil || order.ID != "" || order.AccountID == "" ||
		order.ProvisionerID == "" || order.Replaces != replacesID ||
		order.PoP != nil || order.MTC != nil || order.MTCLifecycle != nil ||
		!acme.ValidOrderProfile(order.Profile) ||
		order.Status != acme.StatusPending ||
		len(replacesID) > 512 ||
		len(authorizations) == 0 ||
		len(authorizations) != len(order.Identifiers) ||
		len(authorizations) > maxReplacementAuthorizations {
		return acme.NewError(acme.ErrorMalformedType,
			"invalid ACME replacement order")
	}
	for i, authorization := range authorizations {
		if authorization == nil || authorization.ID != "" ||
			authorization.AccountID != order.AccountID ||
			authorization.Status != acme.StatusPending ||
			!matchesPoPOrderIdentifier(order.Identifiers[i], authorization) ||
			len(order.Identifiers[i].Value) > maxReplacementFieldBytes ||
			len(authorization.Token) > maxReplacementFieldBytes ||
			len(authorization.Fingerprint) > maxReplacementFieldBytes ||
			len(authorization.Challenges) == 0 ||
			len(authorization.Challenges) > maxReplacementChallengesPerAuthorization {
			return acme.NewError(acme.ErrorMalformedType,
				"invalid replacement authorization")
		}
		for _, challenge := range authorization.Challenges {
			if challenge == nil || challenge.ID != "" ||
				challenge.AccountID != order.AccountID ||
				challenge.Status != acme.StatusPending ||
				len(challenge.Token) > maxReplacementFieldBytes ||
				len(challenge.Value) > maxReplacementFieldBytes ||
				len(challenge.Target) > maxReplacementFieldBytes ||
				challenge.Type == acme.POP01 {
				return acme.NewError(acme.ErrorMalformedType,
					"invalid replacement challenge")
			}
		}
	}
	if err := assignPoPIDs(order, authorizations); err != nil {
		return err
	}
	order.AuthorizationIDs = make([]string, len(authorizations))
	for i, authorization := range authorizations {
		order.AuthorizationIDs[i] = authorization.ID
	}
	for attempt := 0; attempt < 16; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		createdAt, err := db.orderNow(ctx)
		if err != nil {
			return err
		}
		if !createdAt.Before(order.ExpiresAt) {
			return acme.NewError(acme.ErrorMalformedType,
				"replacement order has expired")
		}
		if replacesID != "" {
			if err := db.replacementOccupied(ctx, replacesID); err != nil {
				return err
			}
		}
		tx, err := db.prepareReplacementOrderTx(ctx, order,
			authorizations, replacesID, createdAt)
		if err != nil {
			return err
		}
		if err := db.updateContext(ctx, tx); err == nil {
			return nil
		} else if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		} else if errors.Is(err, database.ErrTimeConditionFailed) {
			// An expiry or quota assertion refused before COMMIT.
			// Recheck expiry, then rebuild this same order for a new window.
			current, clockErr := db.orderNow(ctx)
			if clockErr != nil {
				return errors.Join(err, clockErr)
			}
			if !current.Before(order.ExpiresAt) {
				return acme.NewError(acme.ErrorMalformedType,
					"replacement order has expired")
			}
			if attempt == 15 {
				return fmt.Errorf("replacement order rate window kept changing: %w", err)
			}
			continue
		} else if !errors.Is(err, database.ErrCompareFailed) {
			return fmt.Errorf("replacement order outcome is uncertain: %w", err)
		}
		if replacesID != "" {
			if err := db.replacementOccupied(ctx, replacesID); err != nil {
				return err
			}
		}
		if _, err := db.orderV3ActiveContext(ctx); err != nil {
			return err
		}
		if _, err := db.getBoundedContext(ctx, orderCoreV3Table,
			[]byte(order.ID), maxOrderV3CoreBytes); err == nil {
			return errors.New("replacement order identifier is occupied")
		} else if !nosql.IsErrNotFound(err) {
			return fmt.Errorf("inspect replacement order: %w", err)
		}
	}
	return errors.New("replacement order index remained contended")
}

func (db *DB) prepareReplacementOrderTx(ctx context.Context, order *acme.Order,
	authorizations []*acme.Authorization, replacesID string,
	createdAt time.Time,
) (*database.Tx, error) {
	if createdAt.IsZero() || !createdAt.Before(order.ExpiresAt) {
		return nil, errors.New("invalid replacement creation time")
	}
	accountKey := []byte(order.AccountID)
	accountRaw, err := db.getBoundedContext(ctx, accountTable, accountKey,
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return nil, fmt.Errorf("read replacement account: %w", err)
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != order.AccountID ||
		account.ProvisionerID != order.ProvisionerID ||
		account.Status != acme.StatusValid {
		return nil, acme.ErrAccountKeyInactive
	}
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, err
	}
	orderRow := &dbOrder{
		ID: order.ID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID, Identifiers: order.Identifiers,
		AuthorizationIDs: order.AuthorizationIDs, Status: order.Status,
		NotBefore: order.NotBefore, NotAfter: order.NotAfter,
		CreatedAt: createdAt, ExpiresAt: order.ExpiresAt,
		ReplacementOverlap: order.ReplacementOverlap,
		Replaces:           replacesID, Profile: order.Profile, Assignment: order.Assignment,
		InitialPolicyJSON: order.InitialPolicyJSON,
	}
	records, err := encodeOrderV3(orderRow, 1, nil, nil)
	if err != nil {
		return nil, err
	}
	totalBytes := len(records.core) + len(records.state)
	if totalBytes > maxReplacementTransactionBytes {
		return nil, errors.New("replacement order size exceeds limit")
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, accountKey, accountRaw)
	if replacesID != "" {
		tx.Cmp(orderReplacementTable, []byte(replacesID), nil)
	}
	if db.sqlShared {
		tx.AssertBeforeServerTime(order.ExpiresAt)
	}
	if err := db.createOrderV3Tx(ctx, tx, orderRow); err != nil {
		return nil, err
	}
	for _, authorization := range authorizations {
		challengeIDs := make([]string, len(authorization.Challenges))
		for i, challenge := range authorization.Challenges {
			challengeIDs[i] = challenge.ID
			row := dbChallenge{
				ID: challenge.ID, AccountID: challenge.AccountID,
				Type: challenge.Type, Status: challenge.Status,
				Token: challenge.Token, Value: challenge.Value,
				Target: challenge.Target, CreatedAt: createdAt,
			}
			wire, err := json.Marshal(&row)
			totalBytes += len(wire)
			if err != nil || totalBytes > maxReplacementTransactionBytes {
				return nil, errors.New("replacement challenge size exceeds limit")
			}
			tx.Cmp(challengeTable, []byte(challenge.ID), nil)
			tx.Set(challengeTable, []byte(challenge.ID), wire)
		}
		row := dbAuthz{
			ID: authorization.ID, AccountID: authorization.AccountID,
			Identifier: authorization.Identifier, Status: authorization.Status,
			Token: authorization.Token, Fingerprint: authorization.Fingerprint,
			ChallengeIDs: challengeIDs, Wildcard: authorization.Wildcard,
			CreatedAt: createdAt, ExpiresAt: authorization.ExpiresAt,
		}
		wire, err := json.Marshal(&row)
		totalBytes += len(wire)
		if err != nil || totalBytes > maxReplacementTransactionBytes {
			return nil, errors.New("replacement authorization size exceeds limit")
		}
		tx.Cmp(authzTable, []byte(authorization.ID), nil)
		tx.Set(authzTable, []byte(authorization.ID), wire)
	}
	if replacesID != "" {
		tx.Set(orderReplacementTable, []byte(replacesID), []byte(order.ID))
	}
	if db.sqlShared {
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return nil, err
		}
	}
	return tx, nil
}

func (db *DB) replacementOccupied(ctx context.Context,
	replacesID string,
) error {
	orderID, err := db.getBoundedContext(ctx, orderReplacementTable,
		[]byte(replacesID), maxAccountOrderIDBytes)
	if !nosql.IsErrNotFound(err) {
		if err != nil {
			return fmt.Errorf("read replacement index: %w", err)
		}
		if !validAccountOrderID(string(orderID)) {
			return errors.New("replacement index has no order")
		}
		order, err := db.getDBOrder(ctx, string(orderID))
		if err != nil {
			return fmt.Errorf("read indexed replacement order: %w", err)
		}
		if order.ID != string(orderID) ||
			order.Replaces != replacesID {
			return errors.New("replacement index differs from order")
		}
		if (order.Status == acme.StatusPending || order.Status == acme.StatusReady) && order.MTC == nil {
			now, err := db.orderNow(ctx)
			if err != nil {
				return err
			}
			if !now.Before(order.ExpiresAt) {
				return db.expireReplacement(ctx, order)
			}
		}
		return acme.NewError(acme.ErrorAlreadyReplacedType,
			"certificate already has a replacement order")
	}
	return nil
}

// ReleaseOrderReplacement confirms the release already committed with a
// proven invalidation. A later read alone cannot prove absence of an effect.
func (db *DB) ReleaseOrderReplacement(ctx context.Context,
	orderID string,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if db == nil || db.db == nil || ctx == nil ||
		orderID == "" {
		return errors.New("invalid replacement release")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return fmt.Errorf("read replacement release order: %w", err)
	}
	if order.ID != orderID || order.Replaces == "" ||
		order.Status != acme.StatusInvalid {
		return errors.New("replacement order is not invalid")
	}
	indexRaw, err := db.getBoundedContext(ctx, orderReplacementTable,
		[]byte(order.Replaces), maxAccountOrderIDBytes)
	if nosql.IsErrNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read replacement release index: %w", err)
	}
	if !validAccountOrderID(string(indexRaw)) {
		return errors.New("invalid replacement reservation")
	}
	if bytes.Equal(indexRaw, []byte(orderID)) {
		return errors.New("replacement may have an outstanding signing effect")
	}
	// Another reservation already owns the predecessor.
	return nil
}

func (db *DB) expireReplacement(ctx context.Context, order *dbOrder) error {
	if order.PoP != nil {
		current, err := db.RefreshPoPOrder(ctx, order.AccountID, order.ProvisionerID, order.ID)
		if err != nil {
			return err
		}
		if current != nil && current.Status == acme.StatusInvalid {
			return db.ReleaseOrderReplacement(ctx, order.ID)
		}
		return acme.NewError(acme.ErrorAlreadyReplacedType, "replacement order is still active")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	next := order.clone()
	next.Status = acme.StatusInvalid
	next.Error = acme.NewError(acme.ErrorMalformedType, "order has expired")
	if err := db.setOrderV3Retention(ctx, next); err != nil {
		return err
	}
	if err := db.transitionOrderV3TxWithRecoveryModeContext(ctx, tx, order, next, noHistoricalOrderRecovery); err != nil {
		return err
	}
	if db.sqlShared {
		tx.AssertAtOrAfterServerTime(order.ExpiresAt)
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return err
		}
	}
	if err := db.updateContext(ctx, tx); err != nil {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTimeConditionFailed) {
			return acme.NewError(acme.ErrorAlreadyReplacedType, "replacement order changed")
		}
		return fmt.Errorf("replacement expiration outcome is uncertain: %w", err)
	}
	return nil
}
