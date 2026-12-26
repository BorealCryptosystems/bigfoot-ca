// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestPoPRuntimeReadsRejectOversizedRecords(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.popAccountCapacity = 1
	accountLimit := 2*idLen + 80
	if err := db.db.Set(popAccountActiveTable, []byte("account"),
		bytes.Repeat([]byte("x"), accountLimit+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPAccountSlots("account", 1); err == nil {
		t.Fatal("oversized account index was accepted")
	}
	db.popAccountCapacity = -1
	if _, err := db.readPoPAccountSlots("account", 1); err == nil {
		t.Fatal("invalid account capacity was accepted")
	}
	db.popAccountCapacity = 1
	if err := db.db.Set(popTraceTable, []byte("order"),
		bytes.Repeat([]byte("x"), maxPoPTraceBytes+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPTrace("order"); err == nil {
		t.Fatal("oversized trace was accepted")
	}
	if err := db.ensurePoPTraceAbsent("order"); err == nil {
		t.Fatal("oversized existing trace was treated as absent")
	}
	if err := db.db.Set(popTraceDERTable, []byte("order"),
		bytes.Repeat([]byte("x"),
			2*composite.MaxTransportChainDERBytes+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPSignedChain("order", nil, nil); err == nil {
		t.Fatal("oversized signed DER was accepted")
	}
}

func TestPoPRuntimeReadsAvoidUnboundedGet(t *testing.T) {
	db := newEABAccountTestDB(t)
	trace, err := json.Marshal(popTrace{
		Request:  testPoPRequest(),
		Decision: testPoPDecision(),
		Version:  3, Phase: popTraceReserved, OrderID: "order",
		AccountID: "account", ProvisionerID: "provisioner",
		FinalizerID: "finalizer", UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(popTraceTable, []byte("order"), trace); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(popAccountActiveTable, []byte("account"),
		[]byte("[]")); err != nil {
		t.Fatal(err)
	}
	db.db = &popPageOnlyStore{DB: db.db, forbidPointGet: true}
	if _, err := db.readPoPTrace("order"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.readPoPAccountSlots("account", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.ensurePoPTraceAbsent("order"); err == nil {
		t.Fatal("existing trace was treated as absent")
	}
}

func TestPoPRuntimeResourceReadersRejectOversizedRecords(t *testing.T) {
	db := newEABAccountTestDB(t)
	db.popOrderBytes = 32
	for _, record := range []struct {
		table []byte
		size  int
		read  func() error
	}{
		{orderCoreV3Table, 33, func() error {
			_, err := db.getPoPDBOrder(nil, "record")
			return err
		}},
		{accountTable, 4<<20 + 1, func() error {
			_, err := db.getPoPDBAccount(nil, "record")
			return err
		}},
		{authzTable, 4<<20 + 1, func() error {
			_, err := db.getPoPDBAuthz(nil, "record")
			return err
		}},
		{challengeTable, 4<<20 + 1, func() error {
			_, err := db.getPoPDBChallenge(nil, "record")
			return err
		}},
	} {
		if err := db.db.Set(record.table, []byte("record"),
			bytes.Repeat([]byte("x"), record.size)); err != nil {
			t.Fatal(err)
		}
		if err := record.read(); err == nil {
			t.Fatalf("oversized %s record was accepted", record.table)
		}
	}
}

func TestSQLProcessingPoPOrderSkipsClassicIntent(t *testing.T) {
	db := newEABAccountTestDB(t)
	privateKey, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(privateKey.Destroy)
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := newPoPAccountKey(t)
	order := dbOrder{
		ID: "pop-order", AccountID: "account", ProvisionerID: "provisioner",
		Status: acme.StatusProcessing, CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		PoP: &acme.PoPOrderBinding{
			AccountKeyID: poPKeyID(t, accountPublic),
			SubjectSPKI:  spki, Profile: mlkem.MLKEM512,
			ProvisionerName: "provisioner",
			OrderPayload:    sha256.Sum256([]byte("payload")),
		},
	}
	putIndexedOrder(t, db, &order)
	encoded, err := db.db.Get(orderCoreV3Table, []byte(order.ID))
	if err != nil {
		t.Fatal(err)
	}
	db.sqlShared = true
	loaded, err := db.GetOrder(context.Background(), order.ID)
	if err != nil || loaded.Status != acme.StatusProcessing {
		t.Fatalf("PoP order required a classic intent: %v", err)
	}
	db.popOrderBytes = len(encoded) - 1
	if _, err := db.getPoPOrder(context.Background(), order.ID); err == nil {
		t.Fatal("oversized PoP order return was accepted")
	}
	db.popOrderBytes = len(encoded)
	bounded, err := db.getPoPOrder(context.Background(), order.ID)
	if err != nil || bounded.Status != acme.StatusProcessing {
		t.Fatalf("PoP order at size bound: %v", err)
	}
	classic := dbOrder{
		ID: "classic-order", AccountID: "account", ProvisionerID: "provisioner",
		Status: acme.StatusProcessing, CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	putIndexedOrder(t, db, &classic)
	if _, err := db.GetOrder(context.Background(), classic.ID); err == nil {
		t.Fatal("classic processing order bypassed intent check")
	}
}

func TestPoPOfflineHashRejectsOversizedOrUnknownRecord(t *testing.T) {
	db := newEABAccountTestDB(t)
	if err := db.db.Set(popTraceTable, []byte("order"),
		bytes.Repeat([]byte("x"), maxPoPTraceBytes+1)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.hashOfflineRecord(sha256.New(), popTraceTable,
		"order"); err == nil {
		t.Fatal("oversized trace was included in offline diagnosis hash")
	}
	if _, _, err := db.hashOfflineRecord(sha256.New(), []byte("unknown"),
		"order"); err == nil {
		t.Fatal("unknown bucket was accepted by offline diagnosis")
	}
}

func TestPoPRuntimeReadersRejectExcessiveLinks(t *testing.T) {
	db := newEABAccountTestDB(t)
	order := dbOrder{
		ID: "order", AuthorizationIDs: make([]string, acme.MaxPoPIdentifiers+1),
	}
	encoded, err := json.Marshal(order)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(orderCoreV3Table, []byte(order.ID), encoded); err != nil {
		t.Fatal(err)
	}
	if _, err := db.getPoPDBOrder(nil, order.ID); err == nil {
		t.Fatal("PoP order with excessive authorizations was accepted")
	}
	authorization := dbAuthz{
		ID: "authz", ChallengeIDs: make([]string, acme.MaxPoPIdentifiers+1),
	}
	encoded, err = json.Marshal(authorization)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(authzTable, []byte(authorization.ID), encoded); err != nil {
		t.Fatal(err)
	}
	if _, err := db.getPoPDBAuthz(nil, authorization.ID); err == nil {
		t.Fatal("PoP authorization with excessive challenges was accepted")
	}
}

func TestPoPRuntimeReadersRejectForeignRecordIdentity(t *testing.T) {
	db := newEABAccountTestDB(t)
	for _, record := range []struct {
		table []byte
		value any
		read  func() error
	}{
		{orderCoreV3Table, dbOrder{ID: "foreign"}, func() error {
			_, err := db.getPoPDBOrder(nil, "record")
			return err
		}},
		{accountTable, dbAccount{ID: "foreign"}, func() error {
			_, err := db.getPoPDBAccount(nil, "record")
			return err
		}},
		{authzTable, dbAuthz{ID: "foreign"}, func() error {
			_, err := db.getPoPDBAuthz(nil, "record")
			return err
		}},
		{challengeTable, dbChallenge{ID: "foreign"}, func() error {
			_, err := db.getPoPDBChallenge(nil, "record")
			return err
		}},
	} {
		encoded, err := json.Marshal(record.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(record.table, []byte("record"), encoded); err != nil {
			t.Fatal(err)
		}
		if err := record.read(); err == nil {
			t.Fatalf("foreign %s record identity accepted", record.table)
		}
	}
}
