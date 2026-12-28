// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// createSQLOrder publishes the order and account index together. The account
// record is compared inside the transaction so a simultaneous deactivation
// cannot leave a newly created order for a disabled account.
func (db *DB) createSQLOrder(ctx context.Context, order *dbOrder) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if ctx == nil || order == nil ||
		order.AccountID == "" || order.ID == "" {
		return errors.New("ACME order creation was cancelled or invalid")
	}
	if _, err := db.orderV3ActiveContext(ctx); err != nil {
		return err
	}
	accountKey := []byte(order.AccountID)
	for attempt := 0; attempt < 16; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		accountRaw, err := db.getBoundedContext(ctx, accountTable, accountKey,
			maxClassicSQLAccountRecordBytes)
		if err != nil {
			return fmt.Errorf("read ACME account for order: %w", err)
		}
		var account dbAccount
		if err := json.Unmarshal(accountRaw, &account); err != nil ||
			account.ID != order.AccountID ||
			account.ProvisionerID != order.ProvisionerID ||
			account.Status != acme.StatusValid {
			return acme.ErrAccountKeyInactive
		}
		tx := new(database.Tx)
		tx.Cmp(accountTable, accountKey, accountRaw)
		if err := db.createOrderV3Tx(ctx, tx, order); err != nil {
			return err
		}
		if err := db.updateContext(ctx, tx); err == nil {
			return nil
		} else if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		} else if errors.Is(err, database.ErrTimeConditionFailed) {
			// The SQL clock assertion ran before data writes and before COMMIT.
			// Rebuild the same order transaction for the current window.
			if attempt == 15 {
				return fmt.Errorf("ACME order rate window kept changing: %w", err)
			}
			continue
		} else if !errors.Is(err, database.ErrCompareFailed) {
			return fmt.Errorf("ACME order creation outcome is uncertain: %w", err)
		}
		if _, err := db.getBoundedContext(ctx, orderCoreV3Table,
			[]byte(order.ID), maxOrderV3CoreBytes); err == nil {
			return errors.New("ACME order identifier is already occupied")
		} else if !nosql.IsErrNotFound(err) {
			return fmt.Errorf("inspect ACME order identifier: %w", err)
		}
	}
	return errors.New("ACME account order index remained contended")
}
