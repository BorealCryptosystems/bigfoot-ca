// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestK04PoPMaintenanceAndClassicAtCapacity(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			if err := db.ReconcilePoP(context.Background(), now); err != nil {
				t.Fatal(err)
			}
			accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
				"sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			publicKey := accountKey.Public()
			account := &acme.Account{
				Key: &publicKey, Status: acme.StatusValid,
				ProvisionerID: "provisioner", ProvisionerName: "provisioner",
			}
			if err := db.CreateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			first, err := createK04MaintenanceOrder(t, db, account.ID, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			firstAuthz, err := db.getDBAuthz(context.Background(), first.AuthorizationIDs[1])
			if err != nil {
				t.Fatal(err)
			}
			firstChallenge, err := db.getDBChallenge(context.Background(), firstAuthz.ChallengeIDs[0])
			if err != nil || len(firstChallenge.PoPVerifier) != sha256.Size {
				t.Fatalf("first proof verifier is unavailable: %v", err)
			}
			verifier := bytes.Clone(firstChallenge.PoPVerifier)
			if _, err := db.readPoPSlot(0); err != nil {
				t.Fatalf("first PoP order did not consume capacity: %v", err)
			}
			refused, err := createK04MaintenanceOrder(t, db, account.ID,
				now.Add(time.Hour))
			if err == nil || !strings.Contains(err.Error(),
				"ACME PoP active order capacity is exhausted") || refused.ID != "" {
				t.Fatalf("PoP saturation did not diagnose an unchanged refusal: %v", err)
			}
			assertK04PendingProof(t, db, first, firstAuthz.ID,
				firstChallenge.ID, verifier)
			classic := &acme.Order{
				AccountID: account.ID, ProvisionerID: "provisioner",
				Status:      acme.StatusPending,
				ExpiresAt:   now.Add(time.Hour),
				Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
			}
			if err := db.CreateOrder(context.Background(), classic); err != nil {
				t.Fatalf("PoP saturation blocked a classic order: %v", err)
			}
			if err := db.SweepPoPBatch(context.Background(), now.Add(30*time.Minute),
				0, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := db.readPoPSlot(0); err != nil {
				t.Fatalf("sweep evicted an unexpired order: %v", err)
			}
			assertK04PendingProof(t, db, first, firstAuthz.ID,
				firstChallenge.ID, verifier)
			if err := db.SweepPoPBatch(context.Background(), now.Add(2*time.Hour),
				0, 1); err != nil {
				t.Fatal(err)
			}
			order, err := db.GetOrder(context.Background(), first.ID)
			if err != nil || order.Status != acme.StatusInvalid {
				t.Fatalf("expired order remained active: %v", err)
			}
			if _, err := db.readPoPSlot(0); !nosql.IsErrNotFound(err) {
				t.Fatalf("expired order retained capacity: %v", err)
			}
			expiredAuthz, err := db.getDBAuthz(context.Background(), firstAuthz.ID)
			if err != nil || expiredAuthz.Status != acme.StatusInvalid {
				t.Fatalf("expired PoP authorization is not invalid: %v", err)
			}
			expiredChallenge, err := db.getDBChallenge(context.Background(), firstChallenge.ID)
			if err != nil || expiredChallenge.Status != acme.StatusInvalid ||
				len(expiredChallenge.PoPVerifier) != 0 {
				t.Fatalf("expired PoP proof was not consumed: %v", err)
			}
			if _, err := db.VerifyPoPChallenge(context.Background(),
				account, firstAuthz.ID, firstChallenge.ID,
				[]byte("late proof")); err == nil {
				t.Fatal("late PoP proof was accepted after expiration")
			}
			readAuthz, err := db.GetAuthorization(context.Background(), firstAuthz.ID)
			if err != nil || readAuthz.Status != acme.StatusInvalid ||
				len(readAuthz.Challenges) != 1 ||
				readAuthz.Challenges[0].Status != acme.StatusInvalid {
				t.Fatalf("expired PoP authorization was visible as active: %v", err)
			}
			dnsAuthz, err := db.GetAuthorization(context.Background(),
				first.AuthorizationIDs[0])
			if err != nil || len(dnsAuthz.Challenges) == 0 {
				t.Fatalf("DNS challenge is unavailable: %v", err)
			}
			lateDNS := *dnsAuthz.Challenges[0]
			lateDNS.AuthorizationID = dnsAuthz.ID
			lateDNS.Status = acme.StatusValid
			if err := db.UpdateChallenge(context.Background(), &lateDNS); err == nil {
				t.Fatal("late DNS result revived an expired PoP order")
			}
			afterLateDNS, err := db.GetOrder(context.Background(), first.ID)
			if err != nil || afterLateDNS.Status != acme.StatusInvalid {
				t.Fatalf("late DNS result changed terminal PoP state: %v", err)
			}
			accountSlots, err := db.readPoPAccountSlots(account.ID, 1)
			if err != nil || len(accountSlots) != 0 {
				t.Fatalf("expired PoP order remains in account index: %v", err)
			}
			index, err := db.readPoPCapacityIndex()
			if err != nil || len(index.Members) != 0 || index.AccountCounts[account.ID] != 0 {
				t.Fatalf("expired PoP order remains in capacity index: %v", err)
			}
			second, err := createK04MaintenanceOrder(t, db, account.ID, now.Add(3*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if second.ID == first.ID {
				t.Fatal("new PoP order reused the expired order identity")
			}
			if err := store.Set(popActiveTable, popSlotKey(0),
				[]byte("corrupt slot")); err != nil {
				t.Fatal(err)
			}
			err = db.SweepPoPBatch(context.Background(), now, 0, 1)
			if err == nil ||
				!strings.Contains(err.Error(), "ACME PoP active slot is corrupt") {
				t.Fatalf("corrupt PoP slot was not diagnosed: %v", err)
			}
			var syntaxError *json.SyntaxError
			if !errors.As(err, &syntaxError) {
				t.Fatalf("corrupt PoP slot lost its decoding cause: %v", err)
			}
			if err := db.ReconcilePoP(context.Background(), now); err == nil {
				t.Fatal("reconciliation accepted the corrupt PoP slot")
			}
			corrupt, err := store.Get(popActiveTable, popSlotKey(0))
			if err != nil || string(corrupt) != "corrupt slot" {
				t.Fatalf("corrupt PoP slot was silently changed: %v", err)
			}
			if _, err := createK04MaintenanceOrder(t, db,
				account.ID, now.Add(4*time.Hour)); err == nil ||
				!strings.Contains(err.Error(), "ACME PoP storage is unavailable") {
				t.Fatalf("closed PoP gate admitted another order: %v", err)
			}
			classicAfter := &acme.Order{
				AccountID: account.ID, ProvisionerID: "provisioner",
				Status:      acme.StatusPending,
				ExpiresAt:   now.Add(time.Hour),
				Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
			}
			if err := db.CreateOrder(context.Background(), classicAfter); err != nil {
				t.Fatalf("corrupt PoP state blocked classic order: %v", err)
			}
		})
	}
}

func TestK04PoPSweepBatchWrapsWithoutEviction(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			database, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := database.ConfigurePoP(3, 3, 32<<10); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			if err := database.ReconcilePoP(context.Background(), now); err != nil {
				t.Fatal(err)
			}
			accountKey, err := jose.GenerateJWK("EC", "P-256",
				jose.ES256, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			publicKey := accountKey.Public()
			account := &acme.Account{
				Key: &publicKey, Status: acme.StatusValid,
				ProvisionerID: "provisioner", ProvisionerName: "provisioner",
			}
			if err := database.CreateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			var orders []*acme.Order
			for i := 1; i <= 3; i++ {
				order, err := createK04MaintenanceOrder(t, database,
					account.ID, now.Add(time.Duration(i)*time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				orders = append(orders, order)
			}
			if err := database.SweepPoPBatch(context.Background(),
				now.Add(90*time.Minute), 0, 1); err != nil {
				t.Fatal(err)
			}
			for i, order := range orders {
				stored, err := database.GetOrder(context.Background(), order.ID)
				if err != nil {
					t.Fatal(err)
				}
				want := acme.StatusPending
				if i == 0 {
					want = acme.StatusInvalid
				}
				if stored.Status != want {
					t.Fatalf("batch evicted wrong slot %d: got %s, want %s",
						i, stored.Status, want)
				}
			}
			if err := database.SweepPoPBatch(context.Background(),
				now.Add(4*time.Hour), 2, 2); err != nil {
				t.Fatal(err)
			}
			index, err := database.readPoPCapacityIndex()
			if err != nil || len(index.Members) != 1 ||
				index.Members[orders[1].ID].Slot != 1 {
				t.Fatalf("wrapped batch changed unswept slot: %v", err)
			}
			if err := database.SweepPoPBatch(context.Background(),
				now.Add(4*time.Hour), 1, 1); err != nil {
				t.Fatal(err)
			}
			index, err = database.readPoPCapacityIndex()
			if err != nil || len(index.Members) != 0 {
				t.Fatalf("final batch retained expired capacity: %v", err)
			}
		})
	}
}

func assertK04PendingProof(t *testing.T, db *DB, order *acme.Order,
	authzID, challengeID string, verifier []byte,
) {
	t.Helper()
	storedOrder, err := db.GetOrder(context.Background(), order.ID)
	if err != nil || storedOrder.Status != acme.StatusPending {
		t.Fatalf("active PoP order changed: %v", err)
	}
	authz, err := db.getDBAuthz(context.Background(), authzID)
	if err != nil || authz.Status != acme.StatusPending {
		t.Fatalf("active PoP authorization changed: %v", err)
	}
	challenge, err := db.getDBChallenge(context.Background(), challengeID)
	if err != nil || challenge.Status != acme.StatusPending ||
		!bytes.Equal(challenge.PoPVerifier, verifier) {
		t.Fatalf("active PoP verifier changed: %v", err)
	}
	accountSlots, err := db.readPoPAccountSlots(order.AccountID, 1)
	if err != nil || len(accountSlots) != 1 || accountSlots[0].OrderID != order.ID {
		t.Fatalf("active PoP account index changed: %v", err)
	}
	index, err := db.readPoPCapacityIndex()
	if err != nil || len(index.Members) != 1 ||
		index.AccountCounts[order.AccountID] != 1 ||
		!index.Members[order.ID].Active {
		t.Fatalf("active PoP capacity index changed: %v", err)
	}
}

func createK04MaintenanceOrder(t *testing.T, db *DB, accountID string,
	expires time.Time,
) (*acme.Order, error) {
	t.Helper()
	order, authorizations, verifier := prepareK04MaintenanceOrder(t,
		accountID, expires)
	account, err := db.GetAccount(context.Background(), accountID)
	if err != nil {
		t.Fatal(err)
	}
	order.PoP.AccountKeyID = poPKeyID(t, account.Key)
	order.PoP.AccountKeyGeneration = account.KeyGeneration
	err = db.CreatePoPOrder(context.Background(), order,
		authorizations, verifier)
	return order, err
}

func prepareK04MaintenanceOrder(t *testing.T, accountID string,
	expires time.Time,
) (*acme.Order, []*acme.Authorization, [sha256.Size]byte) {
	t.Helper()
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"identifiers":[{"type":"dns","value":"example.test"},{"type":"pop","value":""}]}`)
	proof, err := popkem.NewChallenge(public, payload)
	if err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID: accountID, ProvisionerID: "provisioner",
		Status: acme.StatusPending,
		Identifiers: []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"}, {Type: acme.PoP},
		},
		ExpiresAt: expires,
		PoP: &acme.PoPOrderBinding{
			SubjectSPKI: spki, Profile: mlkem.MLKEM512,
			ProvisionerName: "provisioner",
			OrderPayload:    sha256.Sum256(payload),
		},
	}
	authorizations := []*acme.Authorization{
		{
			AccountID: accountID, Status: acme.StatusPending,
			Identifier: order.Identifiers[0], ExpiresAt: expires,
			Challenges: []*acme.Challenge{{
				AccountID: accountID, Type: acme.DNS01,
				Status: acme.StatusPending,
			}},
		},
		{
			AccountID: accountID, Status: acme.StatusPending,
			Identifier: order.Identifiers[1], ExpiresAt: expires,
			Challenges: []*acme.Challenge{{
				AccountID: accountID, Type: acme.POP01,
				Status: acme.StatusPending,
				Key:    base64.RawURLEncoding.EncodeToString(spki),
				ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(
					proof.Ciphertext),
			}},
		},
	}
	return order, authorizations, proof.Verifier
}
