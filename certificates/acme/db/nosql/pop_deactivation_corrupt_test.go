// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestCorruptPoPAccountDeactivationBlocksReservedFinalization(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "pop.db"))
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
			if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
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
			put := func(table []byte, id string, record any) {
				t.Helper()
				data, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(table, []byte(id), data); err != nil {
					t.Fatal(err)
				}
			}
			put(accountTable, "account", dbAccount{
				ID: "account", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			})
			put(orderTable, "order", dbOrder{
				ID: "order", AccountID: "account",
				ProvisionerID: "provisioner", Status: acme.StatusProcessing,
				PoP: &acme.PoPOrderBinding{
					SubjectSPKI: spki, Profile: mlkem.MLKEM512,
					ProvisionerName: "provisioner",
					OrderPayload:    sha256.Sum256([]byte("order")),
				},
			})
			put(challengeTable, "challenge", dbChallenge{
				ID: "challenge", AccountID: "account", PoPOrderID: "order",
				Type: acme.POP01, Status: acme.StatusPending,
				PoPVerifier: make([]byte, sha256.Size),
			})
			if err := store.Set(popActiveTable, popSlotKey(0),
				[]byte("corrupt own slot")); err != nil {
				t.Fatal(err)
			}
			account, err := db.GetAccount(context.Background(), "account")
			if err != nil {
				t.Fatal(err)
			}
			account.Status = acme.StatusDeactivated
			db.db = &popFaultDB{DB: store, mode: "too-big"}
			if err := db.UpdateAccount(context.Background(), account); err == nil {
				t.Fatal("failed account write was reported as deactivation")
			}
			db.db = store
			stillValid, err := db.GetAccount(context.Background(), "account")
			if err != nil || stillValid.Status != acme.StatusValid {
				t.Fatalf("failed write changed account state: %v", err)
			}
			if err := db.UpdateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			stored, err := db.GetAccount(context.Background(), "account")
			if err != nil || stored.Status != acme.StatusDeactivated {
				t.Fatalf("account deactivation did not persist: %v", err)
			}
			if db.popReady {
				t.Fatal("PoP gate remained open after corrupt deactivation")
			}
			challenge, err := db.getDBChallenge(context.Background(), "challenge")
			if err != nil || len(challenge.PoPVerifier) != sha256.Size {
				t.Fatalf("corrupt proof was unexpectedly modified: %v", err)
			}
			reopened, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			stored, err = reopened.GetAccount(context.Background(), "account")
			if err != nil || stored.Status != acme.StatusDeactivated {
				t.Fatalf("reopened account became active: %v", err)
			}
			if err := reopened.ConfigurePoP(1, 1, 32<<10); err == nil {
				t.Fatal("reopened corrupt PoP registry was admitted")
			}
			if err := store.Del(popActiveTable, popSlotKey(0)); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(context.Background(),
				time.Now()); err == nil {
				t.Fatal("quarantined PoP controller reopened after a partial repair")
			}
			if err := db.SweepPoPBatch(context.Background(),
				time.Now(), 0, 1); err == nil {
				t.Fatal("PoP upkeep accepted a quarantined controller")
			}
			if err := db.ConfigurePoP(1, 1, 32<<10); err == nil {
				t.Fatal("configuration cleared the live PoP quarantine")
			}
			if db.popReady || !db.popPoisoned {
				t.Fatal("PoP quarantine was lost in the live controller")
			}
		})
	}
}

func TestMalformedPoPAccountIndexDoesNotBlockDeactivation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "pop.db"))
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
			if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(dbAccount{
				ID: "account", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(accountTable, []byte("account"), encoded); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(popAccountActiveTable, []byte("account"),
				[]byte("{malformed")); err != nil {
				t.Fatal(err)
			}
			account, err := db.GetAccount(context.Background(), "account")
			if err != nil {
				t.Fatal(err)
			}
			account.Status = acme.StatusDeactivated
			if err := db.UpdateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			stored, err := db.GetAccount(context.Background(), "account")
			if err != nil || stored.Status != acme.StatusDeactivated ||
				db.popReady {
				t.Fatalf("malformed index prevented safe deactivation: %v", err)
			}
			index, err := store.Get(popAccountActiveTable, []byte("account"))
			if err != nil || string(index) != "{malformed" {
				t.Fatalf("uncertain PoP index was modified: %v", err)
			}
			if err := store.Set(popAccountActiveTable, []byte("account"),
				[]byte("[]")); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(context.Background(),
				time.Now()); err == nil {
				t.Fatal("quarantined PoP controller reopened after index repair")
			}
			if db.popReady || !db.popPoisoned {
				t.Fatal("PoP quarantine was lost after index repair")
			}
		})
	}
}
