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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/smallstep/nosql/database"
)

type classicExternalStartRecord struct {
	Version            int      `json:"version"`
	OrderID            string   `json:"orderId"`
	IntentDigest       [32]byte `json:"intentDigest"`
	ApprovedTemplate   []byte   `json:"approvedTemplate"`
	ResultDigest       string   `json:"resultDigest,omitempty"`
	ResultBoundToClaim bool     `json:"resultBoundToClaim,omitempty"`
	ProfileValidated   bool     `json:"profileValidated,omitempty"`
	ApprovedDigest     [32]byte `json:"approvedDigest,omitempty"`
}

const maxClassicExternalStartRecordBytes = 8 << 10

func (db *DB) readClassicExternalStart(orderID string) ([]byte, error) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded external reads unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationStartedTable,
		[]byte(orderID), maxClassicExternalStartRecordBytes)
	if err != nil {
		return nil, err
	}
	var record classicExternalStartRecord
	if canonicalClassicSQLRecord(raw, &record) != nil ||
		record.Version != 4 || record.OrderID != orderID ||
		record.IntentDigest == [32]byte{} ||
		(record.ResultBoundToClaim != (record.ResultDigest != "") ||
			len(record.ResultDigest) != 0 && len(record.ResultDigest) != 64) ||
		record.ProfileValidated != (record.ApprovedDigest != [32]byte{}) ||
		record.ProfileValidated && !record.ResultBoundToClaim {
		return nil, errors.New("external signing start is invalid")
	}
	approved, err := authority.ParseExternalApprovedTemplate(record.ApprovedTemplate)
	if err != nil || record.ProfileValidated &&
		approved.Digest() != record.ApprovedDigest {
		return nil, errors.New("external approved template differs")
	}
	return raw, nil
}

// BeginClassicExternalSigning commits the one-use claim immediately before
// the native CAS call. A lost claim response is uncertainty, not permission
// to invoke the provider or to retry the claim.
func (db *DB) BeginClassicExternalSigning(ctx context.Context,
	input acme.ClassicExternalFinalizationIntent, digest [32]byte,
	approvedWire []byte,
) error {
	if !validClassicExternalContext(db, ctx) || digest == [32]byte{} {
		return errors.New("external signing claim unavailable")
	}
	if _, err := authority.ParseExternalApprovedTemplate(approvedWire); err != nil {
		return err
	}
	record, expected, err := classicExternalIntentWire(input)
	if err != nil || sha256.Sum256(expected) != digest {
		return errors.New("external signing intent differs")
	}
	intent, intentRaw, err := db.readClassicExternalIntent(record.OrderID)
	if err != nil || !bytes.Equal(intentRaw, expected) ||
		intent.CSRHash != record.CSRHash {
		return errors.New("external signing intent unavailable")
	}
	if _, err := db.readClassicExternalStart(record.OrderID); err == nil {
		return errors.New("external signing already started")
	} else if !database.IsErrNotFound(err) {
		return err
	}
	getter := db.db.(boundedPointGetter)
	operationKey := classicExternalOperationKey(record.OperationID)
	operationRaw, err := getter.GetBounded(classicFinalizationSerialTable,
		operationKey, maxAccountOrderIDBytes)
	if err != nil || !bytes.Equal(operationRaw, []byte(record.OrderID)) {
		return errors.New("external operation reservation differs")
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(record.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != record.AccountID ||
		account.ProvisionerID != record.ProvisionerID {
		return errors.New("external account identity is invalid")
	}
	if account.Status != acme.StatusValid {
		return fmt.Errorf("%w: account inactive",
			acme.ErrClassicExternalSigningDenied)
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return err
	}
	order, err := db.loadOrderV3(ctx, record.OrderID)
	if err != nil || order == nil {
		return errors.New("external processing order unavailable")
	}
	if order.AccountID != record.AccountID ||
		order.ProvisionerID != record.ProvisionerID ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.MTC != nil || order.PoP != nil ||
		!now.Before(order.ExpiresAt) ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > maxClassicSQLAuthorizations {
		return fmt.Errorf("%w: order no longer eligible",
			acme.ErrClassicExternalSigningDenied)
	}
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	start, err := json.Marshal(classicExternalStartRecord{
		Version: 4, OrderID: record.OrderID, IntentDigest: digest,
		ApprovedTemplate: bytes.Clone(approvedWire),
	})
	if err != nil || len(start) > maxClassicExternalStartRecordBytes {
		return errors.New("external signing claim exceeds limit")
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(accountTable, []byte(record.AccountID), accountRaw)
	deadline := order.ExpiresAt
	authzBytes := 0
	for _, id := range order.AuthorizationIDs {
		if !validAccountOrderID(id) {
			return errors.New("invalid external authorization ID")
		}
		raw, readErr := getter.GetBounded(authzTable,
			[]byte(id), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(raw) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return errors.New("external authorization unavailable")
		}
		authzBytes += len(raw)
		var authz dbAuthz
		if json.Unmarshal(raw, &authz) != nil ||
			authz.ID != id || authz.AccountID != record.AccountID {
			return errors.New("external authorization identity is invalid")
		}
		if authz.Status != acme.StatusValid ||
			!now.Before(authz.ExpiresAt) {
			return fmt.Errorf("%w: authorization inactive",
				acme.ErrClassicExternalSigningDenied)
		}
		tx.Cmp(authzTable, []byte(id), raw)
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
	}
	tx.Cmp(classicFinalizationTable, []byte(record.OrderID), intentRaw)
	tx.Cmp(classicFinalizationSerialTable, operationKey, operationRaw)
	tx.Cmp(classicFinalizationStartedTable, []byte(record.OrderID), nil)
	tx.Cmp(classicFinalizationResultTable, []byte(record.OrderID), nil)
	tx.Set(classicFinalizationStartedTable, []byte(record.OrderID), start)
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
		if err := orderTimeGuardsAfterComparisons(tx); err != nil {
			return err
		}
	}
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return fmt.Errorf("%w: order or authorization expired before signing claim",
				acme.ErrClassicExternalSigningDenied)
		}
		return fmt.Errorf("external signing claim effect is uncertain: %w", err)
	}
	return nil
}
