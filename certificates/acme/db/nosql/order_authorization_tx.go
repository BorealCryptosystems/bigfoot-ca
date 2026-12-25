// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// compareOrderAuthorizationTx binds an issuance reservation to the active
// account and every still-valid authorization in the same transaction. A
// concurrent account or authorization deactivation invalidates the compare
// and prevents the new external-effect intent from becoming durable.
func (db *DB) compareOrderAuthorizationTx(tx *database.Tx,
	order *dbOrder,
) error {
	_, err := db.compareOrderAuthorizationAtTx(tx, order, clock.Now())
	return err
}

// compareOrderAuthorizationAtTx returns the earliest authorization expiry so
// SQL callers can assert that the server clock is still before it after locks.
func (db *DB) compareOrderAuthorizationAtTx(tx *database.Tx,
	order *dbOrder, now time.Time,
) (time.Time, error) {
	if db == nil || db.db == nil || tx == nil || order == nil ||
		now.IsZero() ||
		!validAccountOrderID(order.AccountID) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) != len(order.Identifiers) ||
		len(order.AuthorizationIDs) > acme.MaxOrderIdentifiers {
		return time.Time{}, errors.New("ACME order authorization is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return time.Time{}, errors.New("bounded ACME authorization reads are unavailable")
	}
	accountKey := []byte(order.AccountID)
	accountRaw, err := getter.GetBounded(accountTable, accountKey,
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return time.Time{}, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != order.AccountID ||
		account.ProvisionerID != order.ProvisionerID ||
		account.Status != acme.StatusValid {
		return time.Time{}, acme.ErrAccountKeyInactive
	}
	tx.Cmp(accountTable, accountKey, accountRaw)
	if order.Replaces != "" {
		tx.Cmp(orderReplacementTable, []byte(order.Replaces), []byte(order.ID))
	}
	var earliest time.Time
	seen := make(map[string]bool, len(order.AuthorizationIDs))
	for index, authzID := range order.AuthorizationIDs {
		if seen[authzID] {
			return time.Time{}, errors.New("duplicate order authorization")
		}
		seen[authzID] = true
		if !validAccountOrderID(authzID) {
			return time.Time{}, errors.New("invalid ACME authorization identity")
		}
		key := []byte(authzID)
		wire, err := getter.GetBounded(authzTable, key,
			maxClassicSQLAuthorizationRecordBytes)
		if err != nil {
			return time.Time{}, err
		}
		var authorization dbAuthz
		if json.Unmarshal(wire, &authorization) != nil ||
			authorization.ID != authzID ||
			authorization.AccountID != order.AccountID ||
			authorization.Status != acme.StatusValid ||
			!matchesPoPOrderIdentifier(order.Identifiers[index], &acme.Authorization{
				Identifier: authorization.Identifier,
				Wildcard:   authorization.Wildcard,
			}) ||
			!now.Before(authorization.ExpiresAt) {
			return time.Time{}, acme.NewError(acme.ErrorUnauthorizedType,
				"ACME order authorization is no longer valid")
		}
		tx.Cmp(authzTable, key, wire)
		if earliest.IsZero() || authorization.ExpiresAt.Before(earliest) {
			earliest = authorization.ExpiresAt
		}
	}
	return earliest, nil
}
