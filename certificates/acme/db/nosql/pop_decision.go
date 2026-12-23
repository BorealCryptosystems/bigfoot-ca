// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	adminstore "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/smallstep/nosql/database"
)

// ACME order IDs are generated alphanumeric strings. A slash separates the
// two permanent namespaces below from transient DER records keyed by ID.
// Even an abandoned serial remains excluded after the slot is reclaimed.
func (trace *popTrace) serialKey() []byte {
	return []byte("serial/" + trace.Decision.Serial)
}

func (trace *popTrace) serialBinding() ([]byte, error) {
	binding := struct {
		OrderID       string
		AccountID     string
		ProvisionerID string
		FinalizerID   string
		Decision      casapi.KEMIssuanceDecision
		Request       popTraceRequest
	}{
		OrderID: trace.OrderID, AccountID: trace.AccountID,
		ProvisionerID: trace.ProvisionerID, FinalizerID: trace.FinalizerID,
		Decision: trace.Decision, Request: trace.Request,
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(raw)
	return hash[:], nil
}

func (trace *popTrace) reserveSerial(tx *database.Tx) error {
	if !trace.Decision.Valid() {
		return errors.New("invalid PoP issuance decision")
	}
	binding, err := trace.serialBinding()
	if err != nil {
		return err
	}
	serial := []byte(trace.Decision.Serial)
	tx.Cmp(certBySerialTable, serial, nil)
	tx.Cmp(classicFinalizationSerialTable, serial, nil)
	tx.Cmp(popTraceDERTable, trace.serialKey(), nil)
	tx.Set(popTraceDERTable, trace.serialKey(), binding)
	return nil
}

func (trace *popTrace) checkDecision(ctx context.Context) bool {
	decision, ok := casapi.KEMIssuanceDecisionFromContext(ctx)
	return ok && decision == trace.Decision
}

func (trace *popTrace) compareSerial(tx *database.Tx) error {
	binding, err := trace.serialBinding()
	if err != nil {
		return err
	}
	tx.Cmp(popTraceDERTable, trace.serialKey(), binding)
	return nil
}

// A file provisioner is pinned by the authority's configuration lock.
// For an administered provisioner, compare the exact validated row in
// the same transaction as reservation or signing. Never copy that row
// (which may contain webhook credentials) into the issuance trace.
func (db *DB) fencePoPRevision(tx *database.Tx, trace *popTrace) error {
	if !trace.Decision.Valid() {
		return errors.New("incomplete PoP issuance decision")
	}
	if trace.Decision.AdminRevision == "" {
		return nil
	}
	table := []byte("provisioners")
	key := []byte(trace.ProvisionerID)
	raw, err := db.getPoPBounded(table, key, maxClassicSQLAccountRecordBytes)
	if err != nil {
		return errors.New("PoP administration record unavailable")
	}
	revision, err := adminstore.KEMRevisionFromRecord(raw, trace.Decision.AdminAuthorityID, trace.ProvisionerID)
	if err != nil || revision != trace.Decision.AdminRevision {
		return errors.New("PoP administration revision changed")
	}
	tx.Cmp(table, key, raw)
	return nil
}
