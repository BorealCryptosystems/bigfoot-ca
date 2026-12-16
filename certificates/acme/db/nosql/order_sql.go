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
	if ctx == nil || ctx.Err() != nil || order == nil ||
		order.AccountID == "" || order.ID == "" {
		return errors.New("ACME order creation was cancelled or invalid")
	}
	encodedOrder, err := json.Marshal(order)
	if err != nil {
		return err
	}
	accountKey := []byte(order.AccountID)
	for attempt := 0; attempt < 16; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		accountRaw, err := db.db.Get(accountTable, accountKey)
		if err != nil {
			return fmt.Errorf("read ACME account for order: %w", err)
		}
		var account dbAccount
		if err := json.Unmarshal(accountRaw, &account); err != nil ||
			account.ID != order.AccountID || account.Status != acme.StatusValid {
			return acme.ErrAccountKeyInactive
		}
		indexRaw, err := db.db.Get(ordersByAccountIDTable, accountKey)
		if err != nil && !nosql.IsErrNotFound(err) {
			return fmt.Errorf("read ACME account order index: %w", err)
		}
		if nosql.IsErrNotFound(err) {
			indexRaw = nil
		}
		var ids []string
		if indexRaw != nil {
			if err := json.Unmarshal(indexRaw, &ids); err != nil {
				return errors.New("ACME account order index is corrupt")
			}
		}
		indexNext, err := json.Marshal(append(ids, order.ID))
		if err != nil {
			return err
		}
		tx := new(database.Tx)
		tx.Cmp(accountTable, accountKey, accountRaw)
		tx.Cmp(ordersByAccountIDTable, accountKey, indexRaw)
		tx.Cmp(orderTable, []byte(order.ID), nil)
		tx.Set(orderTable, []byte(order.ID), encodedOrder)
		tx.Set(ordersByAccountIDTable, accountKey, indexNext)
		if err := db.db.Update(tx); err == nil {
			return nil
		} else if !errors.Is(err, database.ErrCompareFailed) {
			return fmt.Errorf("ACME order creation outcome is uncertain: %w", err)
		}
		if _, err := db.db.Get(orderTable, []byte(order.ID)); err == nil {
			return errors.New("ACME order identifier is already occupied")
		} else if !nosql.IsErrNotFound(err) {
			return fmt.Errorf("inspect ACME order identifier: %w", err)
		}
	}
	return errors.New("ACME account order index remained contended")
}
