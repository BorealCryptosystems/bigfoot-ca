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
	"os"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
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

// Reservation and signing compare deadlines against the SQL server clock
// inside the transaction. An embedded store cannot exercise those guards.
func runClassicSQLFinalization(t *testing.T, test func(*testing.T, *DB)) {
	t.Helper()
	configureSQLTestMySQLTLS(t)
	configured := false
	for _, backend := range []struct {
		name string
		env  string
	}{
		{name: "postgresql", env: "BIGFOOT_SQL_TEST_POSTGRES_DSN"},
		{name: "mysql", env: "BIGFOOT_SQL_TEST_MYSQL_DSN"},
	} {
		dsn := os.Getenv(backend.env)
		if dsn == "" {
			continue
		}
		configured = true
		t.Run(backend.name, func(t *testing.T) {
			store, err := nosql.New(backend.name, dsn)
			if err != nil {
				t.Fatal("cannot open isolated SQL test database")
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Errorf("close SQL test database: %v", err)
				}
			})
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			_, err = store.Get(classicFinalizationBarrierTable, classicFinalizationBarrierKey)
			if nosql.IsErrNotFound(err) {
				err = db.InitializeClassicSQLBarrier(t.Context())
			}
			if err != nil {
				t.Fatal(err)
			}
			test(t, db)
		})
	}
	if !configured {
		t.Skip("no isolated SQL integration database configured")
	}
}

func registerClassicTestOwner(t *testing.T, db *DB, label string) ClassicSQLFinalizerOwner {
	t.Helper()
	owner, err := db.RegisterClassicSQLFinalizer(t.Context(), label)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.UnregisterClassicSQLFinalizer(context.Background(), owner); err != nil {
			t.Errorf("retire test finalizer: %v", err)
		}
	})
	return owner
}

func seedClassicSQLReadyOrder(t *testing.T, db *DB) string {
	t.Helper()
	return seedAssignedSQLOrder(t, db, nil, time.Time{})
}

func seedAssignedSQLOrder(t *testing.T, db *DB, assignment *registry.Assignment, deadline time.Time) string {
	t.Helper()
	id, err := randID()
	if err != nil {
		t.Fatal(err)
	}
	accountID := "account-" + id
	now := time.Now().UTC()
	authorizationID := "authorization-" + id
	if deadline.IsZero() {
		deadline = now.Add(time.Hour)
	}
	var policy []byte
	if assignment != nil {
		policy = orderPolicyFixture(t)
	}
	for _, entry := range []struct {
		table []byte
		key   string
		value any
	}{
		{accountTable, accountID, dbAccount{
			ID: accountID, ProvisionerID: "provisioner",
			Status: acme.StatusValid,
		}},
		{authzTable, authorizationID, dbAuthz{
			ID: authorizationID, AccountID: accountID,
			Identifier: acme.Identifier{Type: acme.DNS, Value: "example.com"},
			Status:     acme.StatusValid, ExpiresAt: deadline,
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
	putIndexedOrder(t, db, &dbOrder{
		ID: id, AccountID: accountID, ProvisionerID: "provisioner",
		Status: acme.StatusReady, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		Identifiers:      []acme.Identifier{{Type: acme.DNS, Value: "example.com"}},
		AuthorizationIDs: []string{authorizationID}, Assignment: assignment, InitialPolicyJSON: policy,
	})
	return id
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
		AccountID:         "account-" + orderID,
		ProvisionerID:     "provisioner",
		CSR:               acme.ClassicX509CSR{DER: classicSQLTestCSR(t)},
		IssuerFingerprint: sha256.Sum256([]byte("issuer")),
		Serial:            serial,
		Owner:             owner,
	}
}

func TestClassicSQLFinalizationReservationBindsOrderAndSerial(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSQLFinalizationReservationBindsOrderAndSerial)
}

func testClassicSQLFinalizationReservationBindsOrderAndSerial(t *testing.T, db *DB) {
	ctx := context.Background()
	owner := registerClassicTestOwner(t, db, "ca-a")
	orderID := seedClassicSQLReadyOrder(t, db)
	input := classicSQLTestIntent(t, owner, orderID)
	order, digest, err := db.ReserveClassicSQLFinalizationV2(ctx, input)
	if err != nil || order == nil || order.Status != acme.StatusProcessing ||
		digest == [32]byte{} {
		t.Fatalf("reserve: order=%v digest=%x err=%v", order, digest, err)
	}
	intentRaw, err := db.db.Get(classicFinalizationTable, []byte(orderID))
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
	otherID := seedClassicSQLReadyOrder(t, db)
	other := classicSQLTestIntent(t, owner, otherID)
	other.Serial = input.Serial
	if _, _, err := db.ReserveClassicSQLFinalizationV2(ctx, other); err == nil {
		t.Fatal("same serial was reserved for another order")
	}
	current, err := db.getDBOrder(ctx, otherID)
	if err != nil || current == nil || current.Status != acme.StatusReady {
		t.Fatalf("refused serial mutated order: %v, %v", current, err)
	}
}

func TestClassicSQLFinalizationReservationRefusesInvalidInputs(t *testing.T) {
	ctx := context.Background()
	db := newClassicBarrierTestDB(t)
	owner := registerClassicTestOwner(t, db, "ca-a")
	orderID := seedClassicSQLReadyOrder(t, db)
	valid := classicSQLTestIntent(t, owner, orderID)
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
			order, err := db.getDBOrder(ctx, orderID)
			if err != nil || order == nil || order.Status != acme.StatusReady {
				t.Fatalf("invalid intent mutated order: %v, %v", order, err)
			}
		})
	}
}

func TestClassicSQLFinalizationReservationConcurrentOwners(t *testing.T) {
	runClassicSQLFinalization(t, testClassicSQLFinalizationReservationConcurrentOwners)
}

func testClassicSQLFinalizationReservationConcurrentOwners(t *testing.T, db *DB) {
	ctx := context.Background()
	first := registerClassicTestOwner(t, db, "ca-a")
	second := registerClassicTestOwner(t, db, "ca-b")
	orderID := seedClassicSQLReadyOrder(t, db)
	inputs := []acme.ClassicSQLFinalizationIntent{
		classicSQLTestIntent(t, first, orderID),
		classicSQLTestIntent(t, second, orderID),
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
	var winningSerial string
	for index, err := range results {
		if err == nil {
			winners++
			winningSerial = inputs[index].Serial
		}
	}
	if winners != 1 {
		t.Fatalf("two owners produced %d signing claims: %v", winners, results)
	}
	intent, _, err := db.readClassicSQLIntent(orderID)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Serial != winningSerial {
		t.Fatal("stored serial differs from the winning reservation")
	}
}
