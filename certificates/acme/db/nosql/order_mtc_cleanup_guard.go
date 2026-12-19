// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

// requireMTCSQLAuthorityFence keeps every ACME-side MTC SQL mutation on the
// authority's pinned owner connection. The store wrapper adds the generation
// comparison to the same transaction when Update is called.
func (db *DB) requireMTCSQLAuthorityFence() error {
	if db == nil || db.db == nil {
		return errors.New("MTC SQL authority store is unavailable")
	}
	if !db.sqlShared {
		return nil
	}
	owner, ok := db.db.(*authoritydb.DB)
	if !ok || owner == nil {
		return errors.New("MTC SQL authority store differs")
	}
	return owner.AuthorityFenceHealth()
}

// MTCInvalidOrderHasEngagement distinguishes a submitted but definitively
// unsigned SQL order from an invalid order with a durable HSM or certificate
// persistence claim. It never deletes a claim or grants a new effect.
func (db *DB) MTCInvalidOrderHasEngagement(ctx context.Context,
	orderID, accountID string, binding acme.MTCOrderBinding,
) (bool, error) {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		!validAccountOrderID(orderID) ||
		!validAccountOrderID(accountID) || !binding.Valid() {
		return false, errors.New("invalid MTC engagement read")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil {
		return false, err
	}
	if order.Status != acme.StatusInvalid ||
		order.AccountID != accountID || order.MTC == nil ||
		!order.MTC.Valid() || *order.MTC != binding {
		return false, errors.New("invalid MTC order binding differs")
	}
	return db.mtcOrderEngagementPresent(orderID)
}

func (db *DB) mtcOrderEngagementPresent(orderID string) (bool, error) {
	if db == nil || db.db == nil || !db.sqlShared ||
		!validAccountOrderID(orderID) {
		return false, errors.New("MTC engagement store is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return false, errors.New("bounded MTC engagement reads are unavailable")
	}
	prefix := make([]byte, 0,
		len(mtcACMEEffectClaimPrefix)+len(orderID)+1)
	prefix = append(prefix, mtcACMEEffectClaimPrefix...)
	prefix = append(prefix, orderID...)
	prefix = append(prefix, '|')
	_, err := getter.GetBounded(orderV3MetaTable, prefix,
		maxMTCACMEEffectClaimBytes)
	if err == nil {
		return true, nil
	}
	if !nosql.IsErrNotFound(err) {
		return false, err
	}
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return false, errors.New("bounded MTC engagement paging is unavailable")
	}
	page, err := pager.ListPage(orderV3MetaTable, prefix,
		1, maxMTCACMEEffectClaimBytes)
	if err != nil {
		return false, err
	}
	if len(page) == 0 {
		return false, nil
	}
	if page[0] == nil || len(page[0].Key) == 0 {
		return false, errors.New("invalid MTC engagement page")
	}
	return bytes.HasPrefix(page[0].Key, prefix), nil
}
