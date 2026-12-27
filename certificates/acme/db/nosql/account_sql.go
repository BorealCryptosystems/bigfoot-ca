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
	if ctx == nil {
		return errors.New("ACME account creation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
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
	if err := db.updateContext(ctx, tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) && ctx.Err() == nil {
			return fmt.Errorf("ACME account or key index already exists: %w", err)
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
	if ctx == nil {
		return errors.New("ACME account rollover context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous, err := db.getBoundedContext(ctx, accountTable, []byte(accountID),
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
	if err := db.updateContext(ctx, tx); err != nil {
		if !errors.Is(err, database.ErrCompareFailed) || ctx.Err() != nil {
			return fmt.Errorf("ACME account rollover outcome is uncertain: %w", err)
		}
		value, lookupErr := db.getBoundedContext(ctx, accountByKeyIDTable, []byte(newID), 255)
		if lookupErr != nil {
			if !database.IsErrNotFound(lookupErr) {
				return errors.Join(err, fmt.Errorf("account rollover conflict cannot be observed: %w", lookupErr))
			}
		} else {
			if len(value) != 0 {
				existing, accountErr := db.GetAccountByKeyID(ctx, newID)
				if accountErr == nil {
					return &acme.AccountKeyConflictError{
						AccountID: existing.ID,
						Location:  existing.GetLocation(),
					}
				}
				if !acme.IsErrNotFound(accountErr) {
					return errors.Join(err, fmt.Errorf("account rollover conflict cannot be resolved: %w", accountErr))
				}
			}
			return errors.Join(err, errors.New("new account key index is occupied"))
		}
		return acme.ErrAccountKeyChanged
	}
	return nil
}
