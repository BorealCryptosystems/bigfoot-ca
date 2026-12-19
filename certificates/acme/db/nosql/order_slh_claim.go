// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

// BeginSLHSigning is the one-use engagement immediately before the SLH CAS
// call. A lost commit response never grants another signing attempt.
func (db *DB) BeginSLHSigning(ctx context.Context,
	intent acme.SLHFinalizationIntent, certificateDataJSON []byte,
) error {
	if db == nil || !db.slhFinalizationSupported || ctx == nil ||
		ctx.Err() != nil || validateSLHFinalizationIntent(intent) != nil ||
		acme.ValidateClassicSQLCertificateData(certificateDataJSON,
			intent.ProvisionerID) != nil {
		return errors.New("SLH signing claim is unavailable")
	}
	db.orderMu.Lock()
	defer db.orderMu.Unlock()
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded SLH claim reads are unavailable")
	}
	recordRaw, err := getter.GetBounded(slhFinalizationTable,
		[]byte(intent.OrderID), maxSLHIntentRecordBytes)
	if err != nil {
		return err
	}
	var record slhFinalizationRecord
	if decodeSLHFinalizationRecord(recordRaw, &record) != nil ||
		record.Version != slhFinalizationRecordVersion ||
		record.State != slhFinalizationReserved ||
		record.OrderID != intent.OrderID ||
		record.AccountID != intent.AccountID ||
		record.ProvisionerID != intent.ProvisionerID ||
		record.CSRHash != intent.CSRHash ||
		!bytes.Equal(record.CSRDER, intent.CSRDER) ||
		record.Serial != intent.Serial ||
		!record.NotBefore.Equal(intent.NotBefore) ||
		!record.NotAfter.Equal(intent.NotAfter) {
		return errors.New("SLH signing intent differs")
	}
	accountRaw, err := getter.GetBounded(accountTable,
		[]byte(intent.AccountID), maxClassicSQLAccountRecordBytes)
	if err != nil {
		return err
	}
	var account dbAccount
	if json.Unmarshal(accountRaw, &account) != nil ||
		account.ID != intent.AccountID ||
		account.ProvisionerID != intent.ProvisionerID {
		return errors.New("SLH account identity differs")
	}
	if account.Status != acme.StatusValid {
		return fmt.Errorf("%w: account inactive", acme.ErrSLHSigningDenied)
	}
	order, err := db.getDBOrder(ctx, intent.OrderID)
	if err != nil || order == nil {
		return errors.New("SLH processing order is unavailable")
	}
	if order.AccountID != intent.AccountID ||
		order.ProvisionerID != intent.ProvisionerID ||
		order.Status != acme.StatusProcessing || order.CertificateID != "" ||
		order.MTC != nil || order.MTCLifecycle != nil || order.PoP != nil ||
		len(order.AuthorizationIDs) == 0 ||
		len(order.AuthorizationIDs) > acme.MaxOrderIdentifiers ||
		(!db.sqlShared && !clock.Now().Before(order.ExpiresAt)) {
		return fmt.Errorf("%w: order ineligible", acme.ErrSLHSigningDenied)
	}
	deadline := order.ExpiresAt
	serialRaw, err := getter.GetBounded(slhFinalizationSerialTable,
		[]byte(intent.Serial), 255)
	if err != nil || !bytes.Equal(serialRaw, []byte(intent.OrderID)) {
		return errors.New("SLH serial claim differs")
	}
	tx := new(database.Tx)
	indexKey, err := accountOrderIndexKey(order)
	if err != nil {
		return err
	}
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, []byte(order.ID), order.coreRaw)
	tx.Cmp(orderStateV3Table, []byte(order.ID), order.stateRaw)
	tx.Cmp(accountOrderPageV3Table, indexKey, order.indexRaw)
	tx.Cmp(accountTable, []byte(intent.AccountID), accountRaw)
	authzBytes := 0
	for _, authzID := range order.AuthorizationIDs {
		if !validAccountOrderID(authzID) {
			return errors.New("SLH authorization identity is invalid")
		}
		authzRaw, readErr := getter.GetBounded(authzTable,
			[]byte(authzID), maxClassicSQLAuthorizationRecordBytes)
		if readErr != nil ||
			len(authzRaw) > maxClassicSQLAuthorizationCompareBytes-authzBytes {
			return errors.New("SLH authorization comparison exceeds limit")
		}
		authzBytes += len(authzRaw)
		var authz dbAuthz
		if json.Unmarshal(authzRaw, &authz) != nil ||
			authz.ID != authzID ||
			authz.AccountID != intent.AccountID ||
			authz.Status != acme.StatusValid ||
			(!db.sqlShared && !clock.Now().Before(authz.ExpiresAt)) {
			return fmt.Errorf("%w: authorization inactive",
				acme.ErrSLHSigningDenied)
		}
		if authz.ExpiresAt.Before(deadline) {
			deadline = authz.ExpiresAt
		}
		tx.Cmp(authzTable, []byte(authzID), authzRaw)
	}
	record.State = slhFinalizationEngaged
	record.ClaimAuthorized = true
	record.CertificateDataJSON = bytes.Clone(certificateDataJSON)
	engagedRaw, err := json.Marshal(record)
	if err != nil || len(engagedRaw) > maxSLHIntentRecordBytes {
		return errors.New("SLH signing claim exceeds storage limit")
	}
	tx.Cmp(slhFinalizationTable, []byte(intent.OrderID), recordRaw)
	tx.Cmp(slhFinalizationSerialTable, []byte(intent.Serial), serialRaw)
	tx.Cmp(certBySerialTable, []byte(intent.Serial), nil)
	if db.sqlShared {
		tx.AssertBeforeServerTime(deadline)
	}
	tx.Set(slhFinalizationTable, []byte(intent.OrderID), engagedRaw)
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrTimeConditionFailed) {
			return fmt.Errorf("%w: order or authorization expired",
				acme.ErrSLHSigningDenied)
		}
		return errors.New("SLH signing claim outcome is uncertain")
	}
	return nil
}
