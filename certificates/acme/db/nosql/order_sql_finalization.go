// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const classicSignerErrorUncertain = "signer-error-uncertain"

// SQLSharedFinalization reports that the adapter uses a shared SQL store with
// conditional multi-record transactions, not a local database.
func (db *DB) SQLSharedFinalization() bool {
	return db != nil && db.sqlShared
}

func (db *DB) CheckClassicFinalization(ctx context.Context,
	orderID, accountID string, csrHash [32]byte,
) error {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		orderID == "" || accountID == "" {
		return errors.New("classic finalization is unavailable")
	}
	order, err := db.getDBOrder(ctx, orderID)
	if err != nil || order == nil || order.AccountID != accountID ||
		order.Status != acme.StatusProcessing || order.MTC != nil ||
		order.PoP != nil ||
		order.CertificateID != "" {
		return errors.New("classic processing order is invalid")
	}
	if _, err := db.orderV3Active(); err != nil {
		return err
	}
	intent, _, err := db.readClassicSQLIntent(orderID)
	if err != nil || intent.AccountID != accountID ||
		intent.ProvisionerID != order.ProvisionerID ||
		csrHash != [32]byte{} && intent.CSRHash != csrHash {
		return errors.New("classic SQL intent differs from the v3 order")
	}
	if csrHash != [32]byte{} &&
		intent.Outcome == classicSignerErrorUncertain {
		return acme.ErrClassicFinalizationUncertain
	}
	return nil
}
