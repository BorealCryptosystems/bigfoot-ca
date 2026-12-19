// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

// This exercises the real multi-record deactivation transaction at twice the
// configured per-account ceiling, on every qualified local storage driver.
func TestPoPDeactivationBatchCapacity(t *testing.T) {
	const orders = 256
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "pop-capacity.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			// Exercise a batch twice the admitted runtime per-account limit.
			// The fixture intentionally bypasses configuration validation.
			db.popCapacity = orders
			db.popAccountCapacity = orders
			if err := store.Set(popMetadataTable, []byte("slotCapacity"),
				[]byte("v2:256")); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(popMetadataTable, []byte("generation"),
				[]byte("1")); err != nil {
				t.Fatal(err)
			}
			key, err := mlkem.Generate(mlkem.MLKEM1024)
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
			encodedSPKI := base64.RawURLEncoding.EncodeToString(spki)
			encodedCiphertext := base64.RawURLEncoding.EncodeToString(
				make([]byte, 1568))
			put := func(table []byte, key string, value any) {
				t.Helper()
				encoded, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(table, []byte(key), encoded); err != nil {
					t.Fatal(err)
				}
			}
			put(accountTable, "account", dbAccount{
				ID: "account", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			})
			identifiers := make([]acme.Identifier, 0, 106)
			label := strings.Repeat("a", 63)
			for index := 0; index < 105; index++ {
				identifiers = append(identifiers, acme.Identifier{
					Type: acme.DNS,
					Value: fmt.Sprintf("n%03d.%s.%s.%s.%s.test", index,
						label, label, label, strings.Repeat("b", 45)),
				})
			}
			identifiers = append(identifiers, acme.Identifier{Type: acme.PoP})
			refs := make([]popAccountRef, 0, orders)
			for slot := 0; slot < orders; slot++ {
				orderID := fmt.Sprintf("o%031d", slot)
				challengeID := fmt.Sprintf("c%031d", slot)
				authorizationID := fmt.Sprintf("z%031d", slot)
				ref := popAccountRef{
					Slot: slot, OrderID: orderID,
					ChallengeID: challengeID,
				}
				refs = append(refs, ref)
				put(popActiveTable, string(popSlotKey(slot)), popActiveRef{
					Version: 1, OrderID: orderID,
					ChallengeID: challengeID,
					ExpiresAt:   time.Now().Add(time.Hour),
				})
				orderRecord := dbOrder{
					ID: orderID, AccountID: "account",
					Identifiers: identifiers,
					Status:      acme.StatusPending,
					PoP: &acme.PoPOrderBinding{
						SubjectSPKI: spki, Profile: mlkem.MLKEM1024,
						ProvisionerName: "provisioner",
						OrderPayload:    sha256.Sum256([]byte(orderID)),
					},
				}
				if slot == 0 {
					encoded, err := json.Marshal(orderRecord)
					if err != nil || len(encoded) < 30<<10 ||
						len(encoded) > 32<<10 {
						t.Fatalf("stress order record size = %d: %v",
							len(encoded), err)
					}
				}
				put(orderTable, orderID, orderRecord)
				put(challengeTable, challengeID, dbChallenge{
					ID: challengeID, AccountID: "account",
					Type: acme.POP01, Status: acme.StatusPending,
					PoPOrderID: orderID, PoPAuthzID: authorizationID,
					PoPSlot: slot, PoPVerifier: make([]byte, sha256.Size),
					PoPKey:        encodedSPKI,
					PoPCiphertext: encodedCiphertext,
				})
				put(authzTable, authorizationID, dbAuthz{
					ID: authorizationID, AccountID: "account",
					Status: acme.StatusPending, PoPOrderID: orderID,
				})
			}
			put(popAccountActiveTable, "account", refs)
			index, err := db.buildPoPCapacityIndex(orders, 32<<10)
			if err != nil {
				t.Fatal(err)
			}
			put(popMetadataTable, popIndexKey, index)
			account, err := db.GetAccount(context.Background(), "account")
			if err != nil {
				t.Fatal(err)
			}
			account.Status = acme.StatusDeactivated
			db.db = &popFaultDB{DB: store, mode: "too-big"}
			if err := db.UpdateAccount(context.Background(), account); err == nil {
				t.Fatal("oversize transaction error was ignored")
			}
			stillActive, err := db.GetAccount(context.Background(), "account")
			if err != nil || stillActive.Status != acme.StatusValid {
				t.Fatalf("failed transaction partially deactivated account: %v", err)
			}
			for _, slot := range []int{0, orders - 1} {
				challenge, err := db.getDBChallenge(context.Background(),
					fmt.Sprintf("c%031d", slot))
				if err != nil || len(challenge.PoPVerifier) != sha256.Size {
					t.Fatalf("failed transaction consumed verifier %d: %v", slot, err)
				}
			}
			db.db = store
			start := time.Now()
			if err := db.UpdateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d orders, deactivation %s", driver,
				orders, time.Since(start))
			for slot := 0; slot < orders; slot++ {
				if _, err := db.readPoPSlot(slot); !nosql.IsErrNotFound(err) {
					t.Fatalf("slot %d remains: %v", slot, err)
				}
				challenge, err := db.getDBChallenge(context.Background(),
					fmt.Sprintf("c%031d", slot))
				if err != nil || len(challenge.PoPVerifier) != 0 {
					t.Fatalf("verifier %d remains: %v", slot, err)
				}
			}
		})
	}
}
