// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// AuditSLHProcessingIndex inventories both sides of the compact recovery
// index under an offline, exclusively opened store. Repair only creates a
// missing entry for a proven processing order and exact signed result; it
// never deletes a conflicting row or changes an order/certificate outcome.
func (db *DB) AuditSLHProcessingIndex(ctx context.Context,
	repair bool,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if db == nil || !db.offlineOrderMaintenance || ctx == nil ||
		!orderV3WritersIntegrated {
		return errors.New("offline SLH recovery index audit is unavailable")
	}
	active, err := db.orderV3ActiveContext(ctx)
	if err != nil {
		return fmt.Errorf("ACME maintenance schema is unavailable: %w", err)
	}
	if !active {
		return errors.New("SLH recovery index audit requires active v3")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return errors.New("bounded SLH index audit is unavailable")
	}
	var after []byte
	for {
		page, err := db.boundedPage(ctx, slhFinalizationResultTable,
			after, maxSLHResultRecordBytes)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, entry := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := db.auditSLHResultIndexEntry(ctx,
				getter, entry, repair); err != nil {
				return err
			}
			after = bytes.Clone(entry.Key)
		}
	}
	after = nil
	for {
		page, err := db.boundedPage(ctx, slhProcessingResultIndexTable,
			after, maxSLHProcessingIndexBytes)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		for _, entry := range page {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry == nil || !validAccountOrderID(string(entry.Key)) {
				return errors.New("SLH recovery index identity is malformed")
			}
			resultRaw, err := getter.GetBounded(slhFinalizationResultTable,
				entry.Key, maxSLHResultRecordBytes)
			if err != nil {
				return errors.New("SLH indexed result is unavailable")
			}
			expected, err := encodeSLHProcessingIndex(
				string(entry.Key), resultRaw)
			if err != nil || !bytes.Equal(entry.Value, expected) {
				return errors.New("SLH recovery index is orphaned or corrupt")
			}
			order, err := db.loadOrderV3(ctx, string(entry.Key))
			if err != nil || order.Status != acme.StatusProcessing {
				return errors.New("SLH indexed order is not processing")
			}
			after = bytes.Clone(entry.Key)
		}
	}
}

func (db *DB) auditSLHResultIndexEntry(ctx context.Context,
	getter boundedPointGetter, entry *database.Entry, repair bool,
) error {
	if entry == nil || !validAccountOrderID(string(entry.Key)) {
		return errors.New("SLH signed result identity is malformed")
	}
	result, raw, err := db.readSLHSignedResult(string(entry.Key))
	if err != nil || !bytes.Equal(raw, entry.Value) {
		return errors.New("SLH signed result changed during index audit")
	}
	order, err := db.loadOrderV3(ctx, string(entry.Key))
	if err != nil {
		return err
	}
	if order.Status == acme.StatusValid {
		if db.verifyRetainedSLHProof(order, raw, getter) != nil {
			return errors.New("retained SLH result is inconsistent")
		}
		_, err := getter.GetBounded(slhProcessingResultIndexTable,
			entry.Key, maxSLHProcessingIndexBytes)
		if nosql.IsErrNotFound(err) {
			return nil
		}
		return errors.New("terminal SLH result remains indexed")
	}
	if order.Status != acme.StatusProcessing ||
		order.CertificateID != "" || order.MTC != nil ||
		order.MTCLifecycle != nil || order.PoP != nil ||
		result.Serial == "" {
		return errors.New("SLH result has incompatible order state")
	}
	intent, err := db.GetSLHFinalizationIntent(ctx, order.ID)
	if err != nil || intent.AccountID != order.AccountID ||
		intent.ProvisionerID != order.ProvisionerID ||
		intent.CSRHash != result.CSRHash ||
		intent.Serial != result.Serial {
		return errors.New("SLH processing intent differs during index audit")
	}
	intentRaw, err := getter.GetBounded(slhFinalizationTable,
		entry.Key, maxSLHIntentRecordBytes)
	var claim slhFinalizationRecord
	if err != nil || decodeSLHFinalizationRecord(intentRaw, &claim) != nil ||
		claim.State != slhFinalizationEngaged ||
		claim.Version != slhFinalizationRecordVersion ||
		!bytes.Equal(claim.CertificateDataJSON,
			result.CertificateDataJSON) {
		return errors.New("SLH result lacks the durable signing claim")
	}
	if _, err := db.readSLHProcessingIndex(order.ID, raw); err == nil {
		return nil
	}
	prior, err := getter.GetBounded(slhProcessingResultIndexTable,
		entry.Key, maxSLHProcessingIndexBytes)
	if err == nil || !nosql.IsErrNotFound(err) || prior != nil {
		return errors.New("SLH recovery index differs")
	}
	if !repair {
		return errors.New("SLH recovery index entry is missing")
	}
	encoded, err := encodeSLHProcessingIndex(order.ID, raw)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
	tx.Cmp(orderCoreV3Table, entry.Key, order.coreRaw)
	tx.Cmp(orderStateV3Table, entry.Key, order.stateRaw)
	tx.Cmp(slhFinalizationResultTable, entry.Key, raw)
	tx.Cmp(slhProcessingResultIndexTable, entry.Key, nil)
	tx.Set(slhProcessingResultIndexTable, entry.Key, encoded)
	if db.db.Update(tx) != nil {
		if _, err := db.readSLHProcessingIndex(order.ID, raw); err != nil {
			return errors.New("SLH recovery index repair outcome is uncertain")
		}
	}
	return nil
}
