// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

type classicFinalizationRecord struct {
	Version   int      `json:"version"`
	OrderID   string   `json:"orderId"`
	AccountID string   `json:"accountId"`
	CSRHash   [32]byte `json:"csrHash"`
}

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
	if err != nil || order.AccountID != accountID ||
		order.Status != acme.StatusProcessing || order.MTC != nil ||
		order.CertificateID != "" {
		return errors.New("classic processing order is invalid")
	}
	encoded, err := db.db.Get(classicFinalizationTable, []byte(orderID))
	if err != nil {
		return fmt.Errorf("classic finalization intent is unavailable: %w", err)
	}
	var intent classicFinalizationRecord
	if json.Unmarshal(encoded, &intent) != nil || intent.Version != 1 ||
		intent.OrderID != orderID || intent.AccountID != accountID ||
		intent.CSRHash == [32]byte{} ||
		csrHash != [32]byte{} && intent.CSRHash != csrHash {
		return errors.New("classic finalization intent differs from the order or CSR")
	}
	return nil
}

// ReserveClassicFinalization stores the CSR binding before invoking the
// signer. A contending finalizer observes processing and does not sign.
func (db *DB) ReserveClassicFinalization(ctx context.Context,
	orderID, accountID string, csrHash [32]byte,
) (*acme.Order, bool, error) {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		orderID == "" || accountID == "" || csrHash == [32]byte{} {
		return nil, false, errors.New("invalid classic finalization request")
	}
	accountRaw, err := db.db.Get(accountTable, []byte(accountID))
	if err != nil {
		return nil, false, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != accountID || account.Status != acme.StatusValid {
		return nil, false, acme.ErrAccountKeyInactive
	}
	orderRaw, err := db.db.Get(orderTable, []byte(orderID))
	if err != nil {
		return nil, false, err
	}
	var order dbOrder
	if json.Unmarshal(orderRaw, &order) != nil ||
		order.ID != orderID || order.AccountID != accountID ||
		order.MTC != nil || order.PoP != nil {
		return nil, false, errors.New("classic order cannot be reserved")
	}
	if order.Status == acme.StatusProcessing {
		if err := db.CheckClassicFinalization(ctx, orderID,
			accountID, csrHash); err != nil {
			return nil, false, err
		}
		current, err := db.GetOrder(ctx, orderID)
		return current, false, err
	}
	if order.Status != acme.StatusReady || order.CertificateID != "" {
		return nil, false, errors.New("classic order is not ready")
	}
	intent, err := json.Marshal(classicFinalizationRecord{
		Version: 1, OrderID: orderID, AccountID: accountID,
		CSRHash: csrHash,
	})
	if err != nil {
		return nil, false, err
	}
	order.Status = acme.StatusProcessing
	next, err := json.Marshal(&order)
	if err != nil {
		return nil, false, err
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(accountID), accountRaw)
	tx.Cmp(orderTable, []byte(orderID), orderRaw)
	tx.Cmp(classicFinalizationTable, []byte(orderID), nil)
	tx.Set(classicFinalizationTable, []byte(orderID), intent)
	tx.Set(orderTable, []byte(orderID), next)
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return nil, false, errors.New("classic order changed during reservation; retry its current state")
		}
		return nil, false, fmt.Errorf("classic order reservation outcome is uncertain: %w", err)
	}
	current, err := db.GetOrder(ctx, orderID)
	return current, true, err
}

// CompleteClassicFinalization publishes the exact certificate, serial index
// and terminal order state atomically. Failure retains the processing intent.
func (db *DB) CompleteClassicFinalization(ctx context.Context,
	orderID, accountID string, csrHash [32]byte,
	cert *acme.Certificate,
) (*acme.Order, error) {
	if db == nil || !db.sqlShared || ctx == nil || ctx.Err() != nil ||
		cert == nil || orderID == "" || accountID == "" {
		return nil, errors.New("invalid classic finalization completion")
	}
	if err := db.CheckClassicFinalization(ctx, orderID,
		accountID, csrHash); err != nil {
		return nil, err
	}
	accountRaw, err := db.db.Get(accountTable, []byte(accountID))
	if err != nil {
		return nil, err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != accountID || account.Status != acme.StatusValid {
		return nil, acme.ErrAccountKeyInactive
	}
	orderRaw, err := db.db.Get(orderTable, []byte(orderID))
	if err != nil {
		return nil, err
	}
	var order dbOrder
	if json.Unmarshal(orderRaw, &order) != nil || order.ID != orderID ||
		order.AccountID != accountID || order.Status != acme.StatusProcessing ||
		order.CertificateID != "" {
		return nil, errors.New("classic processing order changed")
	}
	intentRaw, err := db.db.Get(classicFinalizationTable, []byte(orderID))
	if err != nil {
		return nil, err
	}
	var intent classicFinalizationRecord
	if json.Unmarshal(intentRaw, &intent) != nil || intent.Version != 1 ||
		intent.OrderID != orderID || intent.AccountID != accountID ||
		intent.CSRHash != csrHash || csrHash == [32]byte{} {
		return nil, errors.New("classic finalization intent changed")
	}
	if cert.AccountID != accountID || cert.OrderID != orderID {
		return nil, errors.New("classic certificate belongs to another order")
	}
	cert.ID, err = randID()
	if err != nil {
		return nil, err
	}
	certRecord, serial, err := certificateRecord(cert)
	if err != nil {
		return nil, err
	}
	certRaw, err := json.Marshal(certRecord)
	if err != nil {
		return nil, err
	}
	serialRaw, err := json.Marshal(&dbSerial{
		Serial: serial, CertificateID: cert.ID,
	})
	if err != nil {
		return nil, err
	}
	order.Status = acme.StatusValid
	order.CertificateID = cert.ID
	next, err := json.Marshal(&order)
	if err != nil {
		return nil, err
	}
	tx := new(database.Tx)
	tx.Cmp(accountTable, []byte(accountID), accountRaw)
	tx.Cmp(orderTable, []byte(orderID), orderRaw)
	tx.Cmp(classicFinalizationTable, []byte(orderID), intentRaw)
	tx.Cmp(certTable, []byte(cert.ID), nil)
	tx.Cmp(certBySerialTable, []byte(serial), nil)
	tx.Set(certTable, []byte(cert.ID), certRaw)
	tx.Set(certBySerialTable, []byte(serial), serialRaw)
	tx.Set(orderTable, []byte(orderID), next)
	tx.Del(classicFinalizationTable, []byte(orderID))
	if err := db.db.Update(tx); err != nil {
		return nil, fmt.Errorf("classic finalization outcome is uncertain: %w", err)
	}
	return db.GetOrder(ctx, orderID)
}
