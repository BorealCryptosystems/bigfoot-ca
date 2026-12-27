// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const maxAccountOrderIDBytes = 64
const maxAccountOrderRecordBytes = 4 << 20
const maxAccountOrderProjectionPages = 32
const maxAccountOrderProjectionPageKeys = 64
const maxAuthorizationOrderValueBytes = 1024
const maxAccountOrderProvisionerIDBytes = 512

type authorizationOrderRef struct {
	Version       int    `json:"version"`
	OrderID       string `json:"orderID"`
	AccountID     string `json:"accountID"`
	ProvisionerID string `json:"provisionerID"`
}

func validAccountOrderID(id string) bool {
	if len(id) == 0 || len(id) > maxAccountOrderIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validAccountOrderProvisionerID(id string) bool {
	return len(id) > 0 && len(id) <= maxAccountOrderProvisionerIDBytes &&
		utf8.ValidString(id) && !bytes.ContainsRune([]byte(id), 0)
}

func accountOrderPrefix(accountID string) ([]byte, error) {
	if !validAccountOrderID(accountID) {
		return nil, errors.New("invalid ACME account order account ID")
	}
	prefix := make([]byte, 1, 1+len(accountID))
	prefix[0] = byte(len(accountID))
	return append(prefix, accountID...), nil
}

func accountOrderIndexKey(order *dbOrder) ([]byte, error) {
	if order == nil || !validAccountOrderID(order.ID) ||
		order.CreatedAt.IsZero() || order.CreatedAt.Unix() < 0 {
		return nil, errors.New("invalid ACME account order index identity")
	}
	key, err := accountOrderPrefix(order.AccountID)
	if err != nil {
		return nil, err
	}
	if len(key)+8+len(order.ID) > 255 {
		return nil, errors.New("ACME account order index key is too long")
	}
	key = binary.BigEndian.AppendUint64(key, ^uint64(order.CreatedAt.Unix()))
	return append(key, order.ID...), nil
}

// GetAccountOrderPage returns pending and ready orders before expiration,
// processing orders while their outcome is reconciled, and valid orders.
// Invalid or filtered orders still consume one scanned slot, so an empty
// page may carry a next cursor. This list is not an authorization source.
func (db *DB) GetAccountOrderPage(ctx context.Context, accountID string,
	after []byte, limit int,
) ([]string, []byte, error) {
	if limit <= 0 || limit > 16 {
		return nil, nil, errors.New("invalid ACME account order page limit")
	}
	release, err := db.acquireOrderList(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, nil, err
	}
	return db.getAccountOrderPageV3(ctx, accountID, after, limit)
}

func (db *DB) projectAccountOrders(ctx context.Context, accountID string,
	includeAll bool,
) ([]string, error) {
	release, err := db.acquireOrderList(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return nil, err
	}
	return db.projectAccountOrdersV3(ctx, accountID, includeAll)
}

// ResolveOrderByAuthorization binds one Wire challenge to its exact order.
// It refuses a missing schema marker and any inconsistent persisted binding.
func (db *DB) ResolveOrderByAuthorization(ctx context.Context,
	authorizationID, challengeID, accountID, provisionerID string,
) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if ctx == nil ||
		!validAccountOrderID(authorizationID) ||
		!validAccountOrderID(challengeID) ||
		!validAccountOrderID(accountID) ||
		!validAccountOrderProvisionerID(provisionerID) {
		return "", errors.New("invalid ACME authorization order request")
	}
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return "", err
	}
	wire, err := db.getBoundedContext(ctx, authorizationOrderV3Table,
		[]byte(authorizationID), maxAuthorizationOrderValueBytes)
	if err != nil {
		return "", fmt.Errorf("read ACME authorization order reference: %w", err)
	}
	var ref authorizationOrderRef
	if json.Unmarshal(wire, &ref) != nil || ref.Version != 3 ||
		ref.AccountID != accountID || ref.ProvisionerID != provisionerID ||
		!validAccountOrderID(ref.OrderID) {
		return "", errors.New("ACME authorization order reference is invalid")
	}
	wire, err = db.getBoundedContext(ctx, authzTable, []byte(authorizationID),
		maxAccountOrderRecordBytes)
	if err != nil {
		return "", fmt.Errorf("read indexed ACME authorization: %w", err)
	}
	var authorization dbAuthz
	if json.Unmarshal(wire, &authorization) != nil ||
		authorization.ID != authorizationID ||
		authorization.AccountID != accountID ||
		!slices.Contains(authorization.ChallengeIDs, challengeID) {
		return "", errors.New("ACME authorization order binding is invalid")
	}
	wire, err = db.getBoundedContext(ctx, challengeTable, []byte(challengeID),
		maxAccountOrderRecordBytes)
	if err != nil {
		return "", fmt.Errorf("read indexed ACME challenge: %w", err)
	}
	var challenge dbChallenge
	if json.Unmarshal(wire, &challenge) != nil ||
		challenge.ID != challengeID || challenge.AccountID != accountID ||
		challenge.Type != acme.WIREOIDC01 && challenge.Type != acme.WIREDPOP01 {
		return "", errors.New("ACME challenge order binding is invalid")
	}
	order, err := db.loadOrderV3(ctx, ref.OrderID)
	if err != nil {
		return "", fmt.Errorf("read ACME authorization order: %w", err)
	}
	if order == nil || order.ID != ref.OrderID ||
		order.AccountID != accountID || order.ProvisionerID != provisionerID ||
		!slices.Contains(order.AuthorizationIDs, authorizationID) {
		return "", errors.New("ACME authorization index points to an invalid order")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return order.ID, nil
}
