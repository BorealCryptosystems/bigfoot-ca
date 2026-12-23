// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func initializeEmptyACMEOrdersV3Test(t *testing.T, store nosql.DB,
	database *acmeNoSQL.DB,
) {
	t.Helper()
	roleTable := []byte("test_acme_authority_role")
	if err := store.CreateTable(roleTable); err != nil {
		t.Fatal(err)
	}
	if err := database.InitializeEmptyOrdersV3(context.Background(),
		acmeNoSQL.OrderV3Limits{}, roleTable, []byte("role"),
		[]byte("test")); err != nil {
		t.Fatal(err)
	}
}

func TestPoPStartupRecoveryFailureClosesAdmission(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "recovery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	database, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	initializeEmptyACMEOrdersV3Test(t, store, database)
	options := &config.ACMEPoPConfig{
		MaxActiveOrders: 1, MaxActivePerAccount: 1,
		MaxStoredOrderBytes: 32 << 10,
		SweepBatchSize:      1, SweepIntervalSeconds: 1,
	}
	failure := errors.New("authority read-back failed")
	worker, err := startPoPServicesWithRecovery(context.Background(),
		database, options, func(context.Context, time.Time, int, int) error {
			return failure
		})
	if worker != nil || !errors.Is(err, failure) {
		t.Fatalf("startup recovery result = %v, %v", worker, err)
	}
	if _, err := database.BeginPoPFinalizer(context.Background(), "order"); err == nil {
		t.Fatal("PoP admission remained open without its recovery worker")
	}
	accountPrivate, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := accountPrivate.Public()
	account := &acme.Account{
		Key: &accountPublic, Status: acme.StatusValid,
		ProvisionerID: "classic", ProvisionerName: "classic",
	}
	if err := database.CreateAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	classic := &acme.Order{
		AccountID: account.ID, ProvisionerID: "classic",
		Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
	}
	if err := database.CreateOrder(context.Background(), classic); err != nil {
		t.Fatalf("failed PoP startup blocked a classic order: %v", err)
	}
	worker, err = startPoPServices(context.Background(), database, options, nil)
	if err != nil {
		t.Fatalf("failed startup kept the PoP lease: %v", err)
	}
	if err := database.SetPoPSQLConflictRetries(1); err == nil {
		t.Fatal("changed PoP retry budget while admission was active")
	}
	token, err := database.BeginPoPFinalizer(context.Background(), "order")
	if err != nil {
		t.Fatalf("restarted worker did not open PoP admission: %v", err)
	}
	database.EndPoPFinalizer("order", token)
	if err := worker.stop(); err != nil {
		t.Fatal(err)
	}
	worker.release()
	if _, err := database.BeginPoPFinalizer(context.Background(), "order"); err == nil {
		t.Fatal("PoP admission remained open after worker shutdown")
	}
	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Error("startup panic did not propagate")
			}
		}()
		_, _ = startPoPServicesWithRecovery(context.Background(), database,
			options, func(context.Context, time.Time, int, int) error {
				panic("injected recovery panic")
			})
	}()
	if _, err := database.BeginPoPFinalizer(context.Background(), "order"); err == nil {
		t.Fatal("startup panic left PoP admission open")
	}
	release, err := database.AcquirePoPLease()
	if err != nil {
		t.Fatalf("startup panic retained the PoP lease: %v", err)
	}
	release()
}

func TestPoPWorkerStopIsBounded(t *testing.T) {
	cancelled := make(chan struct{})
	worker := &popServices{
		cancel: func() { close(cancelled) },
		done:   make(chan struct{}),
	}
	if err := worker.stopWithin(time.Millisecond); err == nil ||
		!strings.Contains(err.Error(), "database remains open") {
		t.Fatalf("incomplete worker stop = %v", err)
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("worker cancellation was not requested")
	}
	close(worker.done)
	worker.cancel = func() {}
	if err := worker.stopWithin(time.Millisecond); err != nil {
		t.Fatalf("completed worker stop = %v", err)
	}
}

func TestPoPWorkerExpiresOrderWithoutClientAccess(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			testPoPWorkerExpiresOrderWithoutClientAccess(t, driver)
		})
	}
}

func testPoPWorkerExpiresOrderWithoutClientAccess(t *testing.T,
	driver string,
) {
	store, err := nosql.New(driver, filepath.Join(t.TempDir(), "upkeep.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	database, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	initializeEmptyACMEOrdersV3Test(t, store, database)
	worker, err := startPoPServices(context.Background(), database,
		&config.ACMEPoPConfig{
			MaxActiveOrders: 1, MaxActivePerAccount: 1,
			MaxStoredOrderBytes: 32 << 10,
			SweepBatchSize:      1, SweepIntervalSeconds: 1,
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = worker.stop()
		worker.release()
	})
	accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountPublic := accountKey.Public()
	account := &acme.Account{
		Key: &accountPublic, Status: acme.StatusValid,
		ProvisionerID: "provisioner", ProvisionerName: "provisioner",
	}
	if err := database.CreateAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	publicKey, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("upkeep order")
	proof, err := popkem.NewChallenge(publicKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(4 * time.Second)
	fingerprint, err := acme.KeyToID(account.Key)
	if err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID: account.ID, ProvisionerID: "provisioner",
		Status: acme.StatusPending, ExpiresAt: expires,
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"},
			{Type: acme.PoP, Value: ""},
		},
		PoP: &acme.PoPOrderBinding{
			AccountKeyID: fingerprint,
			SubjectSPKI:  spki, Profile: mlkem.MLKEM512,
			ProvisionerName: "provisioner",
			OrderPayload:    sha256.Sum256(payload),
		},
	}
	authorizations := []*acme.Authorization{
		{
			AccountID: account.ID, Status: acme.StatusPending,
			ExpiresAt: expires, Identifier: order.Identifiers[0],
			Challenges: []*acme.Challenge{{
				AccountID: account.ID, Type: acme.HTTP01,
				Status: acme.StatusPending,
			}},
		},
		{
			AccountID: account.ID, Status: acme.StatusPending,
			ExpiresAt: expires, Identifier: order.Identifiers[1],
			Challenges: []*acme.Challenge{{
				AccountID: account.ID, Type: acme.POP01,
				Status: acme.StatusPending,
				Key:    base64.RawURLEncoding.EncodeToString(spki),
				ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(
					proof.Ciphertext),
			}},
		},
	}
	if err := database.CreatePoPOrder(context.Background(), order,
		authorizations, proof.Verifier); err != nil {
		t.Fatal(err)
	}
	slotTable := []byte("acme_pop_active")
	slotKey := []byte("0")
	activeSlot, err := store.Get(slotTable, slotKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(slotTable, slotKey, []byte("corrupt")); err != nil {
		t.Fatal(err)
	}
	closedDeadline := time.After(3 * time.Second)
	for {
		_, err := database.RefreshPoPOrder(context.Background(),
			account.ID, "provisioner", order.ID)
		if err != nil && strings.Contains(err.Error(), "reconciliation is required") {
			break
		}
		select {
		case <-closedDeadline:
			t.Fatalf("transient sweep error did not close PoP admission: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := store.Set(slotTable, slotKey, activeSlot); err != nil {
		t.Fatal(err)
	}
	recoveredDeadline := time.After(3 * time.Second)
	for {
		_, err := database.RefreshPoPOrder(context.Background(),
			account.ID, "provisioner", order.ID)
		if err == nil {
			break
		}
		select {
		case <-recoveredDeadline:
			t.Fatalf("worker did not reconcile PoP after transient error: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	deadline := time.After(7 * time.Second)
	for {
		stored, err := database.GetOrder(context.Background(), order.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Status == acme.StatusInvalid {
			break
		}
		select {
		case <-deadline:
			t.Fatal("periodic PoP upkeep did not expire the order")
		case <-time.After(50 * time.Millisecond):
		}
	}
}
