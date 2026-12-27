// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// CreateAccountWithEAB creates the account, key index, EAB binding and reverse
// index in one storage transaction. The old EAB row is compared again after
// JWS validation, so another CA cannot consume the key between those steps.
func (db *DB) CreateAccountWithEAB(ctx context.Context,
	account *acme.Account, validated *acme.ExternalAccountKey,
) error {
	if db == nil || db.db == nil || ctx == nil ||
		account == nil || account.Key == nil || !account.Key.Valid() ||
		!account.Key.IsPublic() ||
		account.Status != acme.StatusValid || account.ProvisionerID == "" ||
		validated == nil || validated.ID == "" ||
		validated.ProvisionerID != account.ProvisionerID ||
		validated.AlreadyBound() || len(validated.HmacKey) == 0 {
		return errors.New("invalid atomic external account binding")
	}
	db.accountMu.Lock()
	defer db.accountMu.Unlock()
	externalAccountKeyMutex.Lock()
	defer externalAccountKeyMutex.Unlock()

	previous, err := db.getBoundedContext(ctx, externalAccountKeyTable,
		[]byte(validated.ID), maxEABRecordBytes)
	if err != nil {
		return fmt.Errorf("read external account key: %w", err)
	}
	var stored dbExternalAccountKey
	if json.Unmarshal(previous, &stored) != nil ||
		stored.ID != validated.ID ||
		stored.ProvisionerID != account.ProvisionerID ||
		stored.Reference != validated.Reference ||
		stored.AccountID != "" || !stored.BoundAt.IsZero() ||
		len(stored.HmacKey) == 0 ||
		subtle.ConstantTimeCompare(stored.HmacKey, validated.HmacKey) != 1 {
		return errors.New("external account key changed or is already bound")
	}
	accountID, err := randID()
	if err != nil {
		return err
	}
	keyID, err := acme.KeyToID(account.Key)
	if err != nil {
		return err
	}
	if keyID == "" {
		return errors.New("invalid account key")
	}
	for _, slot := range []struct {
		table []byte
		key   []byte
	}{
		{accountTable, []byte(accountID)},
		{accountByKeyIDTable, []byte(keyID)},
		{externalAccountKeyByAccountIDTable, []byte(accountID)},
	} {
		if _, err := db.getBoundedContext(ctx, slot.table, slot.key, 1); err == nil {
			return errors.New("account or EAB index is occupied")
		} else if !nosql.IsErrNotFound(err) {
			return fmt.Errorf("check account or EAB index: %w", err)
		}
	}
	created := clock.Now()
	record := dbAccount{
		ID:              accountID,
		Key:             account.Key,
		Contact:         account.Contact,
		Status:          account.Status,
		LocationPrefix:  account.LocationPrefix,
		ProvisionerID:   account.ProvisionerID,
		ProvisionerName: account.ProvisionerName,
		CreatedAt:       created,
	}
	accountWire, err := json.Marshal(&record)
	if err != nil {
		return err
	}
	if len(accountWire) > maxClassicSQLAccountRecordBytes {
		return errors.New("ACME account exceeds stored size limit")
	}
	bound := stored
	bound.AccountID = accountID
	bound.BoundAt = created
	bound.HmacKey = nil
	boundWire, err := json.Marshal(&bound)
	if err != nil || len(boundWire) > maxEABRecordBytes {
		return errors.New("EAB record capacity exceeded")
	}
	transaction := new(database.Tx)
	transaction.Cmp(accountTable, []byte(accountID), nil)
	transaction.Cmp(accountByKeyIDTable, []byte(keyID), nil)
	transaction.Cmp(externalAccountKeyByAccountIDTable, []byte(accountID), nil)
	transaction.Cmp(externalAccountKeyTable, []byte(validated.ID), previous)
	transaction.Set(accountTable, []byte(accountID), accountWire)
	transaction.Set(accountByKeyIDTable, []byte(keyID), []byte(accountID))
	transaction.Set(externalAccountKeyTable, []byte(validated.ID), boundWire)
	transaction.Set(externalAccountKeyByAccountIDTable,
		[]byte(accountID), []byte(validated.ID))
	if err := db.updateContext(ctx, transaction); err != nil {
		return fmt.Errorf("atomic account and EAB creation outcome is uncertain: %w", err)
	}
	account.ID = accountID
	validated.AccountID = accountID
	validated.BoundAt = created
	validated.Policy = bound.Policy
	clear(validated.HmacKey)
	validated.HmacKey = nil
	return nil
}
