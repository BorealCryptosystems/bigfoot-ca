// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

type classicLocalStartRecord struct {
	Version      int      `json:"version"`
	OrderID      string   `json:"orderId"`
	IntentDigest [32]byte `json:"intentDigest"`
}

func (db *DB) readClassicLocalStart(orderID string) ([]byte, error) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded local reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationStartedTable,
		[]byte(orderID), maxClassicSQLStartRecordBytes)
	if err != nil {
		return nil, err
	}
	var record classicLocalStartRecord
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		record.Version != 2 || record.OrderID != orderID ||
		record.IntentDigest == [32]byte{} {
		return nil, errors.New("local signing start is invalid")
	}
	return raw, nil
}

// BeginClassicLocalSigning is the one-use HSM engagement. It checks the
// account again and commits the start before the signer is invoked. After a
// lost response, the start is never granted again, even if no result exists.
func (db *DB) BeginClassicLocalSigning(ctx context.Context,
	input acme.ClassicLocalFinalizationIntent, digest [32]byte,
) error {
	if !validClassicLocalContext(db, ctx) || digest == [32]byte{} {
		return errors.New("local signing start unavailable")
	}
	record, expected, err := classicLocalIntentWire(input)
	if err != nil || sha256.Sum256(expected) != digest {
		return errors.New("local signing intent differs")
	}
	intent, intentRaw, err := db.readClassicLocalIntent(record.OrderID)
	if err != nil {
		return fmt.Errorf("local signing intent unavailable: %w", err)
	}
	if !bytes.Equal(intentRaw, expected) || intent.CSRHash != record.CSRHash {
		return errors.New("local signing intent unavailable")
	}
	if _, err := db.readClassicLocalStart(record.OrderID); err == nil {
		return errors.New("local signing already started")
	} else if !database.IsErrNotFound(err) {
		return err
	}
	getter := db.db.(boundedPointGetter)
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(record.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != record.AccountID ||
		account.ProvisionerID != record.ProvisionerID {
		return errors.New("local signing account identity is invalid")
	}
	if account.Status != acme.StatusValid {
		return fmt.Errorf("%w: account inactive", acme.ErrClassicLocalSigningDenied)
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil {
		return fmt.Errorf("local processing order unavailable: %w", err)
	}
	if order == nil {
		return errors.New("local processing order unavailable")
	}
	if order.AccountID != record.AccountID ||
		!reflect.DeepEqual(order.Assignment, record.Assignment) ||
		order.ProvisionerID != record.ProvisionerID ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.MTC != nil || order.PoP != nil ||
		!clock.Now().Before(order.ExpiresAt) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return fmt.Errorf("%w: order no longer eligible", acme.ErrClassicLocalSigningDenied)
	}
	serialRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		[]byte(record.Serial), classicOwnerRecordLimit)
	if err != nil {
		return err
	}
	var serial classicSQLSerialRecord
	if canonicalClassicSQLRecord(serialRaw, &serial) != nil ||
		serial.Version != 1 || serial.OrderID != record.OrderID ||
		serial.Serial != record.Serial ||
		serial.IssuerFingerprint != record.IssuerFingerprint {
		return errors.New("local serial reservation differs")
	}
	start, err := json.Marshal(classicLocalStartRecord{
		Version: 2, OrderID: record.OrderID, IntentDigest: digest,
	})
	if err != nil || len(start) > maxClassicSQLStartRecordBytes {
		return errors.New("local signing start exceeds limit")
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	authzBytes := 0
	deadline := order.ExpiresAt
	for _, id := range order.AuthorizationIDs {
		if !validAccountOrderID(id) {
			return errors.New("local authorization ID is invalid")
		}
		raw, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(raw) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return errors.New("local authorization unavailable")
		}
		authzBytes += len(raw)
		var authz dbAuthz
		if json.Unmarshal(raw, &authz) != nil ||
			authz.ID != id || authz.AccountID != record.AccountID {
			return errors.New("local authorization identity is invalid")
		}
		if authz.Status != acme.StatusValid ||
			!clock.Now().Before(authz.ExpiresAt) {
			return fmt.Errorf("%w: authorization inactive", acme.ErrClassicLocalSigningDenied)
		}
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
		tx.Cmp(authzTable, []byte(id), raw)
	}
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Cmp(classicFinalizationSerialTable, []byte(record.Serial), serialRaw)
	tx.Cmp(classicFinalizationResultTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationStartedTable, []byte(record.OrderID), nil)
	tx.Set(classicFinalizationStartedTable, []byte(record.OrderID), start)
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
	}
	if err := db.updateClassicJournal(ctx, tx, record.Assignment); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return acme.ErrClassicLocalSigningDenied
		}
		// A committed start with a lost response is still uncertain: the
		// caller must never interpret this read-back as permission to sign.
		return fmt.Errorf("local signing start effect is uncertain: %w", err)
	}
	return nil
}
