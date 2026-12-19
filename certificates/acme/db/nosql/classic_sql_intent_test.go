// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func classicSQLTestCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "example.com"},
		}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func seedClassicSQLReadyOrder(t *testing.T, db *DB, id string) {
	t.Helper()
	now := time.Now().UTC()
	for _, entry := range []struct {
		table []byte
		key   string
		value any
	}{
		{accountTable, "account", dbAccount{
			ID: "account", ProvisionerID: "provisioner",
			Status: acme.StatusValid,
		}},
		{authzTable, "authorization", dbAuthz{
			ID: "authorization", AccountID: "account",
			Status: acme.StatusValid, ExpiresAt: now.Add(time.Hour),
		}},
		{orderTable, id, dbOrder{
			ID: id, AccountID: "account", ProvisionerID: "provisioner",
			Status: acme.StatusReady, ExpiresAt: now.Add(time.Hour),
			AuthorizationIDs: []string{"authorization"},
		}},
	} {
		wire, err := json.Marshal(entry.value)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(entry.table, []byte(entry.key), wire); err != nil {
			t.Fatal(err)
		}
	}
}

func classicSQLTestIntent(t *testing.T, owner ClassicSQLFinalizerOwner,
	orderID string,
) acme.ClassicSQLFinalizationIntent {
	t.Helper()
	serial, err := NewClassicSQLSerial()
	if err != nil {
		t.Fatal(err)
	}
	return acme.ClassicSQLFinalizationIntent{
		OrderID:           orderID,
		AccountID:         "account",
		ProvisionerID:     "provisioner",
		CSR:               acme.ClassicX509CSR{DER: classicSQLTestCSR(t)},
		IssuerFingerprint: sha256.Sum256([]byte("issuer")),
		Serial:            serial,
		Owner:             owner,
	}
}

func TestClassicSQLFinalizationReservationBindsOrderAndSerial(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	owner, err := db.RegisterClassicSQLFinalizer(ctx, "ca-a")
	if err != nil {
		t.Fatal(err)
	}
	seedClassicSQLReadyOrder(t, db, "order-a")
	input := classicSQLTestIntent(t, owner, "order-a")
	order, digest, err := db.ReserveClassicSQLFinalizationV2(ctx, input)
	if err != nil || order.Status != acme.StatusProcessing ||
		digest == [32]byte{} {
		t.Fatalf("reserve: status=%v digest=%x err=%v", order.Status, digest, err)
	}
	intentRaw, err := db.db.Get(classicFinalizationTable, []byte("order-a"))
	if err != nil || sha256.Sum256(intentRaw) != digest {
		t.Fatalf("durable intent differs from digest: %v", err)
	}
	nonceJSON, err := json.Marshal(owner.Nonce)
	if err != nil || bytes.Contains(intentRaw, nonceJSON) {
		t.Fatal("raw owner nonce was persisted in signing intent")
	}
	serialRaw, err := db.db.Get(classicFinalizationSerialTable,
		[]byte(input.Serial))
	if err != nil || len(serialRaw) == 0 {
		t.Fatalf("serial was not reserved: %v", err)
	}
	if _, _, err := db.ReserveClassicSQLFinalizationV2(ctx, input); err == nil {
		t.Fatal("second signer claimed a processing order")
	}
	seedClassicSQLReadyOrder(t, db, "order-b")
	other := classicSQLTestIntent(t, owner, "order-b")
	other.Serial = input.Serial
	if _, _, err := db.ReserveClassicSQLFinalizationV2(ctx, other); err == nil {
		t.Fatal("same serial was reserved for another order")
	}
	current, err := db.getDBOrder(ctx, "order-b")
	if err != nil || current.Status != acme.StatusReady {
		t.Fatalf("refused serial mutated order: %v, %v", current.Status, err)
	}
}

func TestClassicSQLFinalizationReservationRefusesInvalidInputs(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	owner, err := db.RegisterClassicSQLFinalizer(ctx, "ca-a")
	if err != nil {
		t.Fatal(err)
	}
	seedClassicSQLReadyOrder(t, db, "order")
	valid := classicSQLTestIntent(t, owner, "order")
	for name, change := range map[string]func(*acme.ClassicSQLFinalizationIntent){
		"unsigned CSR": func(input *acme.ClassicSQLFinalizationIntent) {
			input.CSR = acme.ClassicX509CSR{DER: []byte("bad")}
		},
		"oversized CSR": func(input *acme.ClassicSQLFinalizationIntent) {
			input.CSR = acme.ClassicX509CSR{
				DER: bytes.Repeat([]byte{'x'}, maxClassicSQLCSRDERBytes+1),
			}
		},
		"wrong provisioner": func(input *acme.ClassicSQLFinalizationIntent) {
			input.ProvisionerID = "other"
		},
		"stale owner": func(input *acme.ClassicSQLFinalizationIntent) {
			input.Owner.Generation++
		},
		"nonreserved serial": func(input *acme.ClassicSQLFinalizationIntent) {
			input.Serial = "123"
		},
		"oversized serial": func(input *acme.ClassicSQLFinalizationIntent) {
			input.Serial = "1000000000000000000000000000000000000000"
		},
		"missing issuer": func(input *acme.ClassicSQLFinalizationIntent) {
			input.IssuerFingerprint = [32]byte{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := valid
			change(&input)
			if _, _, err := db.ReserveClassicSQLFinalizationV2(ctx, input); err == nil {
				t.Fatal("invalid intent was reserved")
			}
			order, err := db.getDBOrder(ctx, "order")
			if err != nil || order.Status != acme.StatusReady {
				t.Fatalf("invalid intent mutated order: %v, %v", order.Status, err)
			}
		})
	}
}

func TestClassicSQLFinalizationReservationConcurrentOwners(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	first, err := db.RegisterClassicSQLFinalizer(ctx, "ca-a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.RegisterClassicSQLFinalizer(ctx, "ca-b")
	if err != nil {
		t.Fatal(err)
	}
	seedClassicSQLReadyOrder(t, db, "order")
	inputs := []acme.ClassicSQLFinalizationIntent{
		classicSQLTestIntent(t, first, "order"),
		classicSQLTestIntent(t, second, "order"),
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]error, 2)
	for index := range inputs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, results[index] = db.ReserveClassicSQLFinalizationV2(
				ctx, inputs[index])
		}()
	}
	close(start)
	wg.Wait()
	winners := 0
	for _, err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("two owners produced %d signing claims: %v", winners, results)
	}
	intent, _, err := db.readClassicSQLIntent("order")
	if err != nil {
		t.Fatal(err)
	}
	if intent.Serial != inputs[0].Serial && intent.Serial != inputs[1].Serial {
		t.Fatal("winning serial differs from both contenders")
	}
}
