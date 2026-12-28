// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// putPoPOrderTransitionTx keeps the PoP side records in the same transaction
// as the order, account index and v3 quota. The loaded order carries the exact
// v3 state/index snapshot; a stale writer loses the compare-and-swap.
func (db *DB) putPoPOrderTransitionTx(tx *database.Tx,
	next *dbOrder, certificate *acme.Certificate,
) error {
	return db.putPoPOrderTransitionTxWithContext(context.Background(),
		tx, next, certificate)
}

func (db *DB) putPoPOrderTransitionTxWithContext(ctx context.Context,
	tx *database.Tx, next *dbOrder, certificate *acme.Certificate,
) error {
	if tx == nil || next == nil {
		return errors.New("invalid PoP order transition")
	}
	if len(next.stateRaw) == 0 {
		return errors.New("PoP order lacks v3 state")
	}
	if next.Status == acme.StatusValid {
		if err := db.setOrderV3RetentionFromCertificateWithContext(ctx, next,
			certificate); err != nil {
			return err
		}
	} else if next.Status == acme.StatusInvalid {
		if err := db.setOrderV3Retention(ctx, next); err != nil {
			return err
		}
	}
	old := next.clone()
	return db.transitionOrderV3TxWithRecoveryModeContext(ctx, tx, old, next, noHistoricalOrderRecovery)
}
