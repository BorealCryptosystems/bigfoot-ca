// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestPoPOrderCreationIsAtomicOnSupportedStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, profile := range []mlkem.Profile{
			mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
		} {
			t.Run(driver+"/"+string(profile), func(t *testing.T) {
				store, err := nosql.New(driver, filepath.Join(t.TempDir(), "pop.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := store.Close(); err != nil {
						t.Error(err)
					}
				})
				db, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
				accountPublic := newPoPAccountKey(t)
				account, err := json.Marshal(dbAccount{
					Key: accountPublic,
					ID:  "account", Status: acme.StatusValid,
					ProvisionerID: "provisioner",
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(accountTable, []byte("account"), account); err != nil {
					t.Fatal(err)
				}
				privateKey, err := mlkem.Generate(profile)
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
				payload := []byte(`{"identifiers":[{"type":"dns","value":"example.test"},{"type":"pop","value":""}]}`)
				proof, err := popkem.NewChallenge(publicKey, payload)
				if err != nil {
					t.Fatal(err)
				}
				order := &acme.Order{
					AccountID: "account", ProvisionerID: "provisioner",
					Status: acme.StatusPending,
					Identifiers: []acme.Identifier{
						{Type: acme.DNS, Value: "example.test"},
						{Type: acme.PoP, Value: ""},
					},
					ExpiresAt: time.Now().Add(time.Hour),
					PoP: &acme.PoPOrderBinding{
						AccountKeyID: poPKeyID(t, accountPublic),
						SubjectSPKI:  spki, Profile: profile,
						ProvisionerName: "provisioner",
						OrderPayload:    sha256.Sum256(payload),
					},
				}
				challenge := &acme.Challenge{
					AccountID: "account", Type: acme.POP01,
					Status:              acme.StatusPending,
					Key:                 base64.RawURLEncoding.EncodeToString(spki),
					ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(proof.Ciphertext),
				}
				authorizations := []*acme.Authorization{
					{
						AccountID: "account", Status: acme.StatusPending,
						Identifier: order.Identifiers[0],
						ExpiresAt:  order.ExpiresAt,
						Challenges: []*acme.Challenge{{
							AccountID: "account", Type: acme.DNS01,
							Status: acme.StatusPending,
						}},
					},
					{
						AccountID: "account", Status: acme.StatusPending,
						Identifier: order.Identifiers[1],
						ExpiresAt:  order.ExpiresAt,
						Challenges: []*acme.Challenge{challenge},
					},
				}
				if err := db.CreatePoPOrder(context.Background(), order,
					authorizations, proof.Verifier); err != nil {
					t.Fatal(err)
				}
				loaded, err := db.GetOrder(context.Background(), order.ID)
				if err != nil || loaded.PopKey != challenge.Key ||
					loaded.PoP == nil || !loaded.PoP.Valid() {
					t.Fatalf("stored order invalid: %v", err)
				}
				storedChallenge, err := db.GetChallenge(context.Background(),
					challenge.ID, authorizations[1].ID)
				if err != nil || storedChallenge.ChallengeCiphertext !=
					challenge.ChallengeCiphertext || storedChallenge.Key != challenge.Key {
					t.Fatalf("stored challenge invalid: %v", err)
				}
				ref, err := db.readPoPSlot(0)
				if err != nil || ref.OrderID != order.ID ||
					ref.ChallengeID != challenge.ID {
					t.Fatalf("active slot invalid: %v", err)
				}
				db.popMu.Lock()
				db.popReady = false
				db.popMu.Unlock()
				classic := &acme.Order{
					AccountID: "account", ProvisionerID: "provisioner",
					Status:      acme.StatusPending,
					ExpiresAt:   time.Now().Add(time.Hour),
					Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "classic.example.test"}},
				}
				if err := db.CreateOrder(context.Background(), classic); err != nil {
					t.Fatalf("closed PoP gate blocked classic order: %v", err)
				}
				if _, err := db.GetOrdersByAccountID(context.Background(),
					"account"); err != nil {
					t.Fatalf("closed PoP gate blocked classic account index: %v", err)
				}
				db.popMu.Lock()
				db.popReady = true
				db.popMu.Unlock()
				storedOrderBytes, err := store.Get(orderCoreV3Table, []byte(order.ID))
				if err != nil {
					t.Fatal(err)
				}
				reduced, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := reduced.ConfigurePoP(1, 1,
					len(storedOrderBytes)-1); err == nil {
					t.Fatal("startup accepted an active order over the new size limit")
				}
				if err := db.UpdateChallenge(context.Background(), storedChallenge); err == nil {
					t.Fatal("isolated PoP challenge update accepted")
				}
				if err := db.UpdateOrder(context.Background(), loaded); err == nil {
					t.Fatal("isolated PoP order update accepted")
				}
				clientProof, err := popkem.ClientProof(privateKey,
					proof.Ciphertext, payload)
				if err != nil {
					t.Fatal(err)
				}
				authenticated, err := db.GetAccount(context.Background(), "account")
				if err != nil {
					t.Fatal(err)
				}
				var attempts [2]struct {
					challenge *acme.Challenge
					err       error
				}
				var group sync.WaitGroup
				for i := range attempts {
					group.Add(1)
					go func(i int) {
						defer group.Done()
						attempts[i].challenge, attempts[i].err =
							db.VerifyPoPChallenge(context.Background(),
								authenticated, authorizations[1].ID,
								challenge.ID, clientProof)
					}(i)
				}
				group.Wait()
				clear(clientProof)
				successes := 0
				for _, attempt := range attempts {
					if attempt.err == nil && attempt.challenge.Status == acme.StatusValid {
						successes++
					}
				}
				if successes != 1 {
					t.Fatalf("concurrent PoP proofs succeeded %d times", successes)
				}
				if _, err := db.VerifyPoPChallenge(context.Background(),
					authenticated, authorizations[1].ID, challenge.ID,
					[]byte("replayed proof")); err == nil {
					t.Fatal("consumed PoP challenge accepted a replay")
				}
				stored, err := db.getDBChallenge(context.Background(), challenge.ID)
				if err != nil || len(stored.PoPVerifier) != 0 {
					t.Fatalf("terminal challenge retains verifier: %v", err)
				}
				ref, err = db.readPoPSlot(0)
				if err != nil || ref.OrderID != order.ID {
					t.Fatalf("unfinished order lost its active slot: %v", err)
				}
				loaded, err = db.GetOrder(context.Background(), order.ID)
				if err != nil || loaded.Status != acme.StatusPending {
					t.Fatalf("order changed before name authorization: %v", err)
				}
				accountSlots, err := db.readPoPAccountSlots("account", 1)
				if err != nil || len(accountSlots) != 1 ||
					accountSlots[0].Slot != 0 ||
					accountSlots[0].OrderID != order.ID ||
					accountSlots[0].ChallengeID != challenge.ID {
					t.Fatalf("account active index is inconsistent: %v, %v",
						accountSlots, err)
				}
				metadata, err := store.Get(popMetadataTable,
					[]byte("slotCapacity"))
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(popMetadataTable, []byte("slotCapacity"),
					[]byte("257")); err != nil {
					t.Fatal(err)
				}
				unconfiguredCapacity, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := unconfiguredCapacity.ConfigurePoP(1, 1, 32<<10); err == nil {
					t.Fatal("oversized capacity metadata allowed a startup scan")
				}
				if err := store.Set(popMetadataTable, []byte("slotCapacity"),
					metadata); err != nil {
					t.Fatal(err)
				}
				if err := store.Del(popMetadataTable,
					[]byte("slotCapacity")); err != nil {
					t.Fatal(err)
				}
				unconfigured, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := unconfigured.ConfigurePoP(1, 1, 32<<10); err == nil {
					t.Fatal("missing metadata with active PoP state was accepted")
				}
				if err := store.Set(popMetadataTable,
					[]byte("slotCapacity"), metadata); err != nil {
					t.Fatal(err)
				}
				reopened, err := newMigratedACMEStore(t, store)
				if err != nil {
					t.Fatal(err)
				}
				if err := reopened.ConfigurePoP(1, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				if err := reopened.ReconcilePoP(context.Background(),
					time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := reopened.readPoPSlot(0); err != nil {
					t.Fatalf("reconciliation lost a live order: %v", err)
				}
				indexBytes, err := store.Get(popAccountActiveTable,
					[]byte("account"))
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(popAccountActiveTable,
					[]byte("account"), bytes.Repeat([]byte("x"), 1024)); err != nil {
					t.Fatal(err)
				}
				if _, err := db.readPoPAccountSlots("account", 1); err == nil {
					t.Fatal("oversized account index was decoded")
				}
				if err := store.Set(popAccountActiveTable,
					[]byte("account"), []byte("[]")); err != nil {
					t.Fatal(err)
				}
				if err := reopened.ReconcilePoP(context.Background(),
					time.Now()); err == nil {
					t.Fatal("reconciliation accepted an inconsistent account index")
				}
				if err := store.Set(popAccountActiveTable,
					[]byte("account"), indexBytes); err != nil {
					t.Fatal(err)
				}
				if err := reopened.ReconcilePoP(context.Background(),
					time.Now()); err != nil {
					t.Fatalf("reconciliation after index repair: %v", err)
				}
				if err := db.ConfigurePoP(2, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
				if err := store.Set(popActiveTable, popSlotKey(1),
					[]byte("invalid foreign slot")); err != nil {
					t.Fatal(err)
				}
				publicAccount, err := db.GetAccount(context.Background(), "account")
				if err != nil {
					t.Fatal(err)
				}
				publicAccount.Status = acme.StatusDeactivated
				if err := db.UpdateAccount(context.Background(), publicAccount); err != nil {
					t.Fatal(err)
				}
				inactive, err := db.GetAccount(context.Background(), "account")
				if err != nil || inactive.Status != acme.StatusDeactivated {
					t.Fatalf("account deactivation depended on corrupt PoP slot: %v", err)
				}
				if err := db.ReconcilePoP(context.Background(), time.Now()); err == nil {
					t.Fatal("reconciliation accepted a corrupt foreign slot")
				}
				if db.popReady {
					t.Fatal("failed reconciliation left PoP admission open")
				}
				if err := store.Del(popActiveTable, popSlotKey(1)); err != nil {
					t.Fatal(err)
				}
				if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
					t.Fatalf("reconciliation after slot repair: %v", err)
				}
				if _, err := db.readPoPSlot(0); err == nil {
					t.Fatal("deactivation retained an active PoP slot")
				}
				accountSlots, err = db.readPoPAccountSlots("account", 2)
				if err != nil || len(accountSlots) != 0 {
					t.Fatalf("deactivation retained an account slot: %v, %v",
						accountSlots, err)
				}
				stored, err = db.getDBChallenge(context.Background(), challenge.ID)
				if err != nil || len(stored.PoPVerifier) != 0 {
					t.Fatal("deactivation retained a proof verifier")
				}
				loaded, err = db.GetOrder(context.Background(), order.ID)
				if err != nil || loaded.Status != acme.StatusInvalid {
					t.Fatalf("deactivation left the order active: %v", err)
				}
				if err := reopened.ConfigurePoP(2, 1, 32<<10); err != nil {
					t.Fatal(err)
				}
				if err := reopened.ReconcilePoP(context.Background(),
					time.Now()); err != nil {
					t.Fatalf("reconciliation after deactivation: %v", err)
				}
			})
		}
	}
}
