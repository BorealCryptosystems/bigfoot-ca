// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func TestClassicSigningStartWithoutResultKeepsExclusiveIntent(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSigningStartWithoutResultKeepsExclusiveIntent)
}

func testClassicSigningStartWithoutResultKeepsExclusiveIntent(t *testing.T, db *DB) {
	ctx := context.Background()
	owner := registerClassicTestOwner(t, db, "ca-a")
	orderID := seedClassicSQLReadyOrder(t, db)
	input := classicSQLTestIntent(t, owner, orderID)
	reserved, digest, err := db.ReserveClassicSQLFinalizationV2(ctx, input)
	if err != nil || reserved == nil || reserved.Status != acme.StatusProcessing {
		t.Fatalf("reserve signing intent: order=%v err=%v", reserved, err)
	}
	changed := input
	changed.CSR = acme.ClassicX509CSR{DER: classicSQLTestCSR(t)}
	if err := db.BeginClassicSQLSigning(ctx, changed, digest); err == nil {
		t.Fatal("a different CSR started signing")
	}
	if err := db.BeginClassicSQLSigning(ctx, input, digest); err != nil {
		t.Fatalf("commit signing start: %v", err)
	}
	if err := db.BeginClassicSQLSigning(ctx, input, digest); err == nil {
		t.Fatal("started signing twice")
	}
	if _, _, err := db.ReserveClassicSQLFinalizationV2(ctx, input); err == nil {
		t.Fatal("processing order acquired a second signing intent")
	}
	order, err := db.GetOrder(ctx, orderID)
	if err != nil || order == nil || order.Status != acme.StatusProcessing || order.CertificateID != "" {
		t.Fatalf("unresolved signing became terminal: order=%v err=%v", order, err)
	}
	if _, err := db.GetClassicSignedResult(ctx, orderID); !nosql.IsErrNotFound(err) {
		t.Fatalf("unrecorded signature appeared as a result: %v", err)
	}
	raw, err := db.readClassicSQLStart(orderID)
	var start classicSQLStartRecord
	if err != nil || json.Unmarshal(raw, &start) != nil || start.IntentDigest != digest {
		t.Fatal("signing start did not retain the reserved intent digest")
	}
	intent, wire, err := db.readClassicSQLIntent(orderID)
	if err != nil || sha256.Sum256(wire) != digest || intent.CSRHash != sha256.Sum256(input.CSR.RawDER()) {
		t.Fatal("retry changed the durable signing intent")
	}
}

// An existing uncertain outcome must remain visible across repeated checks,
// including after a request for a different CSR. No SQL clock is needed here.
func TestClassicSigningErrorKeepsExclusiveIntent(t *testing.T) {
	db := newClassicBarrierTestDB(t)
	owner := registerClassicTestOwner(t, db, "ca-a")
	input := classicSQLTestIntent(t, owner, "order")
	now := time.Now().UTC()
	putIndexedOrder(t, db, &dbOrder{
		ID:               input.OrderID,
		AccountID:        input.AccountID,
		ProvisionerID:    input.ProvisionerID,
		Status:           acme.StatusProcessing,
		CreatedAt:        now,
		ExpiresAt:        now.Add(time.Hour),
		AuthorizationIDs: []string{"authorization"},
	})
	intent, _, err := classicSQLIntentWire(input)
	if err != nil {
		t.Fatal(err)
	}
	intent.Outcome = classicSignerErrorUncertain
	wire, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(classicFinalizationTable, []byte(input.OrderID), wire); err != nil {
		t.Fatal(err)
	}
	check := func(hash [32]byte) error {
		return db.CheckClassicFinalization(t.Context(), input.OrderID, input.AccountID, hash)
	}
	if err := check(sha256.Sum256([]byte("other"))); err == nil || errors.Is(err, acme.ErrClassicFinalizationUncertain) {
		t.Fatal("a different CSR matched the stored intent")
	}
	for range 2 {
		if err := check(intent.CSRHash); !errors.Is(err, acme.ErrClassicFinalizationUncertain) {
			t.Fatalf("uncertain signing outcome was lost: %v", err)
		}
	}
	if _, _, err := db.ReserveClassicSQLFinalizationV2(t.Context(), input); err == nil {
		t.Fatal("uncertain outcome allowed another reservation")
	}
	current, err := db.GetOrder(t.Context(), input.OrderID)
	if err != nil || current == nil || current.Status != acme.StatusProcessing || current.CertificateID != "" {
		t.Fatalf("uncertain order became terminal: %v", err)
	}
	_, stored, err := db.readClassicSQLIntent(input.OrderID)
	if err != nil || !bytes.Equal(stored, wire) {
		t.Fatal("retry changed the stored uncertainty diagnostic")
	}
}
