// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql/database"
)

// createSQLAccount binds the new account and key index in one transaction.
// The absence checks reserve both keys until the transaction commits.
func (db *DB) createSQLAccount(ctx context.Context, account *acme.Account,
	record *dbAccount, keyID []byte,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("ACME account creation was cancelled")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(account.ID), nil)
	tx.Cmp(accountByKeyIDTable, keyID, nil)
	tx.Set(accountTable, []byte(account.ID), encoded)
	tx.Set(accountByKeyIDTable, keyID, []byte(account.ID))
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return errors.New("ACME account or key index already exists")
		}
		return fmt.Errorf("ACME account creation outcome is uncertain: %w", err)
	}
	return nil
}

// rotateSQLAccount checks both key indexes and the account record inside the
// transaction. A failed comparison leaves all three unchanged.
func (db *DB) rotateSQLAccount(ctx context.Context, accountID string,
	newKey *jose.JSONWebKey, oldID, newID string,
) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("ACME account rollover was cancelled")
	}
	previous, err := db.getPoPBounded(accountTable, []byte(accountID),
		maxClassicSQLAccountRecordBytes)
	if err != nil {
		return err
	}
	var current dbAccount
	if err := json.Unmarshal(previous, &current); err != nil ||
		current.ID != accountID || current.Key == nil ||
		current.Status != acme.StatusValid {
		return acme.ErrAccountKeyInactive
	}
	currentID, err := acme.KeyToID(current.Key)
	if err != nil || currentID != oldID {
		return acme.ErrAccountKeyChanged
	}
	if err := current.rotateKey(newKey); err != nil {
		return err
	}
	encoded, err := json.Marshal(&current)
	if err != nil {
		return err
	}
	if len(encoded) > maxClassicSQLAccountRecordBytes {
		return acme.NewErrorISE("account exceeds stored size limit")
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(accountID), previous)
	tx.Cmp(accountByKeyIDTable, []byte(oldID), []byte(accountID))
	tx.Cmp(accountByKeyIDTable, []byte(newID), nil)
	tx.Set(accountTable, []byte(accountID), encoded)
	tx.Set(accountByKeyIDTable, []byte(newID), []byte(accountID))
	tx.Del(accountByKeyIDTable, []byte(oldID))
	if err := db.db.Update(tx); err != nil {
		if !errors.Is(err, database.ErrCompareFailed) {
			return fmt.Errorf("ACME account rollover outcome is uncertain: %w", err)
		}
		if value, lookupErr := db.db.Get(accountByKeyIDTable,
			[]byte(newID)); lookupErr == nil {
			if len(value) != 0 {
				if existing, accountErr := db.GetAccountByKeyID(ctx,
					newID); accountErr == nil {
					return &acme.AccountKeyConflictError{
						AccountID: existing.ID,
						Location:  existing.GetLocation(),
					}
				}
			}
			return errors.New("new account key index is occupied")
		}
		return acme.ErrAccountKeyChanged
	}
	return nil
}
