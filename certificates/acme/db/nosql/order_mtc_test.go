// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func newMTCOrderTestDB(t *testing.T, store nosql.DB) (*DB, error) {
	t.Helper()
	db, err := newMigratedACMEStore(t, store)
	if err != nil {
		return nil, err
	}
	account, err := json.Marshal(dbAccount{
		ID: "account", ProvisionerID: "provisioner", Status: acme.StatusValid,
	})
	if err != nil {
		return nil, err
	}
	if err := db.db.Set(accountTable, []byte("account"), account); err != nil {
		return nil, err
	}
	return db, nil
}

func prepareMTCOrder(t testing.TB, db *DB, status acme.Status) *acme.Order {
	t.Helper()
	authorizationID, err := randID()
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	authorization, err := json.Marshal(dbAuthz{
		ID: authorizationID, AccountID: "account", Status: acme.StatusValid,
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
		ExpiresAt:  expires,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(authzTable, []byte(authorizationID), authorization); err != nil {
		t.Fatal(err)
	}
	return &acme.Order{
		AccountID: "account", ProvisionerID: "provisioner",
		Status: status, ExpiresAt: expires,
		Identifiers:      []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
		AuthorizationIDs: []string{authorizationID},
	}
}

func TestReserveMTCOrderRealStore(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "order.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			db, err := newMTCOrderTestDB(t, store)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			newOrder := func() *acme.Order {
				o := prepareMTCOrder(t, db, acme.StatusReady)
				if err := db.CreateOrder(ctx, o); err != nil {
					t.Fatal(err)
				}
				return o
			}
			order := newOrder()
			binding := acme.MTCOrderBinding{
				RequestID: sha256.Sum256([]byte("request")),
				CSRHash:   sha256.Sum256([]byte("csr")),
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "wrong", "provisioner", binding); err == nil {
				t.Fatal("foreign account reserved an order")
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account", "wrong", binding); err == nil {
				t.Fatal("foreign provisioner reserved an order")
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account", "provisioner", acme.MTCOrderBinding{}); err == nil {
				t.Fatal("empty binding was accepted")
			}
			reserved, err := db.ReserveMTCOrder(ctx, order.ID, "account", "provisioner", binding)
			if err != nil {
				t.Fatal(err)
			}
			if reserved.Status != acme.StatusProcessing || reserved.MTC == nil || *reserved.MTC != binding {
				t.Fatalf("incorrect reservation: status=%q binding=%v", reserved.Status, reserved.MTC)
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, order.ID, "wrong", "provisioner", binding); err == nil {
				t.Fatal("foreign account marked an order processing")
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, order.ID, "account", "provisioner", differentBinding(binding)); err == nil {
				t.Fatal("different request marked an order processing")
			}
			reserved, err = db.MarkMTCOrderProcessing(ctx, order.ID, "account", "provisioner", binding)
			if err != nil || reserved.Status != acme.StatusProcessing {
				t.Fatalf("failed to mark submitted request processing: order=%v err=%v", reserved, err)
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, order.ID, "account", "provisioner", binding); err != nil {
				t.Fatalf("same processing transition was not idempotent: %v", err)
			}
			if err := reserved.UpdateStatus(ctx, db); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(reserved)
			if err != nil {
				t.Fatal(err)
			}
			var public map[string]any
			if err := json.Unmarshal(encoded, &public); err != nil {
				t.Fatal(err)
			}
			if _, exposed := public["mtc"]; exposed {
				t.Fatal("internal request binding was exposed")
			}
			readyRetry := newOrder()
			if _, err := db.ReserveMTCOrder(ctx, readyRetry.ID, "account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ReserveMTCOrder(ctx, readyRetry.ID, "account", "provisioner", binding); err == nil {
				t.Fatal("processing order acquired a second reservation")
			}
			different := binding
			different.CSRHash = sha256.Sum256([]byte("other csr"))
			if _, err := db.ReserveMTCOrder(ctx, readyRetry.ID, "account", "provisioner", different); err == nil {
				t.Fatal("different CSR replaced an existing request")
			}
			reserved.MTC = nil
			if err := db.UpdateOrder(ctx, reserved); err == nil {
				t.Fatal("order binding was erased")
			}
			stored, err := db.GetOrder(ctx, order.ID)
			if err != nil || stored.MTC == nil || *stored.MTC != binding {
				t.Fatalf("binding was not durable: order=%v err=%v", stored, err)
			}
			stored.Status = acme.StatusReady
			if err := db.UpdateOrder(ctx, stored); err == nil {
				t.Fatal("processing order returned to ready")
			}
			stored.Status = acme.StatusProcessing
			stored.CertificateID = "unrelated"
			if err := db.UpdateOrder(ctx, stored); err == nil {
				t.Fatal("processing order acquired a certificate URL")
			}
			stored.Status = acme.StatusValid
			if err := db.UpdateOrder(ctx, stored); err == nil {
				t.Fatal("unregistered certificate completed an MTC order")
			}

			concurrent := newOrder()
			first := binding
			second := different
			second.RequestID = sha256.Sum256([]byte("other request"))
			var wg sync.WaitGroup
			results := make(chan error, 2)
			for _, candidate := range []acme.MTCOrderBinding{first, second} {
				wg.Add(1)
				go func(candidate acme.MTCOrderBinding) {
					defer wg.Done()
					_, err := db.ReserveMTCOrder(ctx, concurrent.ID, "account", "provisioner", candidate)
					results <- err
				}(candidate)
			}
			wg.Wait()
			close(results)
			successes := 0
			for err := range results {
				if err == nil {
					successes++
				}
			}
			if successes != 1 {
				t.Fatalf("concurrent reservations: got %d successes, want 1", successes)
			}
			stored, err = db.GetOrder(ctx, concurrent.ID)
			if err != nil || stored.MTC == nil ||
				(*stored.MTC != first && *stored.MTC != second) {
				t.Fatalf("concurrent binding was not durable: order=%v err=%v", stored, err)
			}
		})
	}
}

func TestExpiredProcessingMTCOrderPreservesReconciliation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "order.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMTCOrderTestDB(t, store)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			order := prepareMTCOrder(t, db, acme.StatusReady)
			if err := db.CreateOrder(ctx, order); err != nil {
				t.Fatal(err)
			}
			binding := acme.MTCOrderBinding{
				RequestID: sha256.Sum256([]byte("request")),
				CSRHash:   sha256.Sum256([]byte("csr")),
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID,
				"account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, order.ID,
				"account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			old, err := db.getDBOrder(ctx, order.ID)
			if err != nil {
				t.Fatal(err)
			}
			var oldState orderStateV3
			if err := json.Unmarshal(old.stateRaw, &oldState); err != nil {
				t.Fatal(err)
			}
			expired := old.clone()
			expired.CreatedAt = time.Now().Add(-2 * time.Hour)
			expired.ExpiresAt = time.Now().Add(-time.Minute)
			records, err := encodeOrderV3(expired, oldState.Revision,
				old.terminalAt, old.retainUntil)
			if err != nil {
				t.Fatal(err)
			}
			oldIndexKey, err := accountOrderIndexKey(old)
			if err != nil {
				t.Fatal(err)
			}
			newIndexKey, err := accountOrderIndexKey(expired)
			if err != nil {
				t.Fatal(err)
			}
			index, err := encodeOrderIndexV3(orderIndexV3FromRecords(
				orderV3Core(expired), records.stateData))
			if err != nil {
				t.Fatal(err)
			}
			tx := new(database.Tx)
			tx.Set(orderCoreV3Table, []byte(order.ID), records.core)
			tx.Set(orderStateV3Table, []byte(order.ID), records.state)
			tx.Del(accountOrderPageV3Table, oldIndexKey)
			tx.Set(accountOrderPageV3Table, newIndexKey, index)
			if err := db.db.Update(tx); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID,
				"account", "provisioner", binding); err == nil {
				t.Fatal("expired processing order acquired another intent")
			}
			got, err := db.GetOrder(ctx, order.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := got.UpdateStatus(ctx, db); err != nil ||
				got.Status != acme.StatusProcessing {
				t.Fatalf("expired processing order: %v, %v", got, err)
			}
			stored, err := db.GetOrder(ctx, order.ID)
			if err != nil || stored.Status != acme.StatusProcessing ||
				stored.MTC == nil || *stored.MTC != binding || stored.CertificateID != "" {
				t.Fatalf("persisted expiry: %v, %v", stored, err)
			}
		})
	}
}

func TestReserveMTCOrderSurvivesReopen(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "order.db")
			store, err := nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			db, err := newMTCOrderTestDB(t, store)
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			ctx := context.Background()
			order := prepareMTCOrder(t, db, acme.StatusReady)
			binding := acme.MTCOrderBinding{
				RequestID: sha256.Sum256([]byte("request")),
				CSRHash:   sha256.Sum256([]byte("csr")),
			}
			if err := db.CreateOrder(ctx, order); err != nil {
				store.Close()
				t.Fatal(err)
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account", "provisioner", binding); err != nil {
				store.Close()
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			store, err = nosql.New(driver, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			db, err = newMTCOrderTestDB(t, store)
			if err != nil {
				t.Fatal(err)
			}
			got, err := db.GetOrder(ctx, order.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != acme.StatusProcessing || got.MTC == nil || *got.MTC != binding {
				t.Fatalf("reservation changed after reopen: status=%q binding=%v", got.Status, got.MTC)
			}
			got, err = db.MarkMTCOrderProcessing(ctx, order.ID, "account", "provisioner", binding)
			if err != nil || got.Status != acme.StatusProcessing {
				t.Fatalf("reservation could not resume after reopen: order=%v err=%v", got, err)
			}
		})
	}
}

func differentBinding(binding acme.MTCOrderBinding) acme.MTCOrderBinding {
	binding.RequestID = sha256.Sum256([]byte("different request"))
	return binding
}

func TestCompleteMTCOrderRealStore(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "order.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			db, err := newMTCOrderTestDB(t, store)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			order := prepareMTCOrder(t, db, acme.StatusReady)
			if err := db.CreateOrder(ctx, order); err != nil {
				t.Fatal(err)
			}
			binding := acme.MTCOrderBinding{
				RequestID: sha256.Sum256([]byte("request")),
				CSRHash:   sha256.Sum256([]byte("csr")),
			}
			if _, err := db.ReserveMTCOrder(ctx, order.ID, "account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, order.ID, "account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(12345),
				Subject:      pkix.Name{CommonName: "test.example"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template,
				publicKey, privateKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			certificate := &acme.Certificate{
				AccountID: "account", OrderID: order.ID, Leaf: leaf,
			}
			if _, err := db.CompleteMTCOrder(ctx, order.ID, "other", "provisioner", binding, certificate); err == nil {
				t.Fatal("foreign account completed an MTC order")
			}
			completed, err := db.CompleteMTCOrder(ctx, order.ID, "account", "provisioner", binding, certificate)
			if err != nil || completed.Status != acme.StatusValid ||
				completed.CertificateID != "mtc-"+order.ID {
				t.Fatalf("completion failed: order=%v err=%v", completed, err)
			}
			if _, err := db.CompleteMTCOrder(ctx, order.ID, "account", "provisioner", binding, certificate); err != nil {
				t.Fatalf("same DER was not idempotent: %v", err)
			}
			stored, err := db.GetCertificateBySerial(ctx, leaf.SerialNumber.String())
			if err != nil || stored.OrderID != order.ID ||
				!bytes.Equal(stored.Leaf.Raw, der) {
				t.Fatalf("exact DER not indexed: certificate=%v err=%v", stored, err)
			}
			changed := *leaf
			changed.Raw = append([]byte(nil), leaf.Raw...)
			changed.Raw[len(changed.Raw)-1] ^= 1
			if _, err := db.CompleteMTCOrder(ctx, order.ID, "account", "provisioner", binding,
				&acme.Certificate{AccountID: "account", OrderID: order.ID, Leaf: &changed}); err == nil {
				t.Fatal("same order accepted different DER")
			}
			secondOrder := prepareMTCOrder(t, db, acme.StatusReady)
			if err := db.CreateOrder(ctx, secondOrder); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ReserveMTCOrder(ctx, secondOrder.ID, "account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			if _, err := db.MarkMTCOrderProcessing(ctx, secondOrder.ID, "account", "provisioner", binding); err != nil {
				t.Fatal(err)
			}
			template.SerialNumber = big.NewInt(12346)
			secondDER, err := x509.CreateCertificate(rand.Reader, template, template,
				publicKey, privateKey)
			if err != nil {
				t.Fatal(err)
			}
			secondLeaf, err := x509.ParseCertificate(secondDER)
			if err != nil {
				t.Fatal(err)
			}
			secondCertificate := &acme.Certificate{
				AccountID: "account", OrderID: secondOrder.ID, Leaf: secondLeaf,
			}
			secondID := "mtc-" + secondOrder.ID
			partial := &dbCert{
				ID: secondID, AccountID: "account", OrderID: secondOrder.ID,
				Leaf:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secondDER}),
				CreatedAt: time.Now().UTC(),
			}
			if err := db.save(ctx, secondID, partial, nil, "MTC certificate", certTable); err != nil {
				t.Fatal(err)
			}
			if _, err := db.GetCertificateBySerial(ctx, secondLeaf.SerialNumber.String()); err == nil {
				t.Fatal("partial write unexpectedly had a serial index")
			}
			if _, err := db.CompleteMTCOrder(ctx, secondOrder.ID, "account", "provisioner",
				binding, secondCertificate); err != nil {
				t.Fatalf("partial certificate write was not repaired: %v", err)
			}
			indexed, err := db.GetCertificateBySerial(ctx, secondLeaf.SerialNumber.String())
			if err != nil || indexed.OrderID != secondOrder.ID ||
				!bytes.Equal(indexed.Leaf.Raw, secondDER) {
				t.Fatalf("partial write repair lost exact DER: cert=%v err=%v", indexed, err)
			}
		})
	}
}
