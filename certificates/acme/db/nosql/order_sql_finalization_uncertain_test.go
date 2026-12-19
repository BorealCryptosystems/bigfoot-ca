// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func TestClassicSigningErrorKeepsExclusiveIntent(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	db.sqlShared = true
	accountWire, err := json.Marshal(dbAccount{
		ID: "account", Status: acme.StatusValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	orderWire, err := json.Marshal(dbOrder{
		ID: "order", AccountID: "account", Status: acme.StatusReady,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(accountTable, []byte("account"), accountWire); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(orderTable, []byte("order"), orderWire); err != nil {
		t.Fatal(err)
	}
	csrHash := sha256.Sum256([]byte("csr"))
	reserved, first, err := db.ReserveClassicFinalization(ctx,
		"order", "account", csrHash)
	if err != nil || !first || reserved.Status != acme.StatusProcessing {
		t.Fatalf("classic reservation: first=%v err=%v", first, err)
	}
	if err := db.MarkClassicFinalizationUncertain(ctx,
		"order", "account", sha256.Sum256([]byte("other"))); err == nil {
		t.Fatal("wrong CSR changed signing outcome")
	}
	if err := db.MarkClassicFinalizationUncertain(ctx,
		"order", "account", csrHash); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkClassicFinalizationUncertain(ctx,
		"order", "account", csrHash); err != nil {
		t.Fatalf("repeat diagnostic was not idempotent: %v", err)
	}
	current, err := db.GetOrder(ctx, "order")
	if err != nil || current.Status != acme.StatusProcessing ||
		current.CertificateID != "" {
		t.Fatalf("uncertain order became terminal: %v", err)
	}
	if _, first, err := db.ReserveClassicFinalization(ctx,
		"order", "account", csrHash); err == nil || first ||
		!strings.Contains(err.Error(), "operator reconciliation") {
		t.Fatalf("uncertain order allowed a second sign: first=%v err=%v", first, err)
	}
	intentWire, err := db.db.Get(classicFinalizationTable, []byte("order"))
	if err != nil {
		t.Fatal(err)
	}
	var intent classicFinalizationRecord
	if err := json.Unmarshal(intentWire, &intent); err != nil ||
		intent.Outcome != classicSignerErrorUncertain {
		t.Fatalf("uncertain diagnostic was not durable: %v", err)
	}
}
