// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// CheckOrderMandate compares an authenticated order against the immutable
// core, active account, replacement owner and every authorization in one
// snapshot. This check grants no signing lease. The effect owner must carry
// the same comparisons into its own transaction at engagement.
func (db *DB) CheckOrderMandate(ctx context.Context, o *acme.Order) error {
	if db == nil || ctx == nil || ctx.Err() != nil || o == nil || !validAccountOrderID(o.ID) {
		return errors.New("invalid ACME mandate")
	}
	stored, err := db.getDBOrder(ctx, o.ID)
	if err != nil {
		return err
	}
	if stored.AccountID != o.AccountID || stored.ProvisionerID != o.ProvisionerID ||
		stored.Profile != o.Profile || stored.Replaces != o.Replaces ||
		stored.ReplacementOverlap != o.ReplacementOverlap || !stored.ExpiresAt.Equal(o.ExpiresAt) ||
		!stored.NotBefore.Equal(o.NotBefore) || !stored.NotAfter.Equal(o.NotAfter) ||
		!slices.Equal(stored.Identifiers, o.Identifiers) || !slices.Equal(stored.AuthorizationIDs, o.AuthorizationIDs) ||
		!bytes.Equal(stored.InitialPolicyJSON, o.InitialPolicyJSON) ||
		!reflect.DeepEqual(stored.Assignment, o.Assignment) || !reflect.DeepEqual(stored.PoP, o.PoP) {
		return errors.New("ACME mandate differs from order")
	}
	if (stored.Status != acme.StatusReady && stored.Status != acme.StatusProcessing) || stored.Status != o.Status {
		return acme.NewError(acme.ErrorOrderNotReadyType, "ACME order changed before mandate verification")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	if !now.Before(stored.ExpiresAt) {
		return acme.NewError(acme.ErrorOrderNotReadyType, "ACME order expired")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(o.ID), stored.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(o.ID), stored.stateRaw)
	deadline, err := db.compareOrderAuthorizationAtTx(tx, stored, now)
	if err != nil {
		return err
	}
	if db.sqlShared {
		if stored.ExpiresAt.Before(deadline) {
			deadline = stored.ExpiresAt
		}
		tx.AssertBeforeServerTime(deadline)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = db.db.Update(tx)
	// This transaction is read-only and the comparison failure commits no
	// effect. Keep storage failures distinct from an outdated authorization.
	if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) || errors.Is(err, database.ErrTimeConditionFailed) {
		return acme.WrapError(acme.ErrorOrderNotReadyType, err, "ACME mandate changed before engagement")
	}
	return err
}
