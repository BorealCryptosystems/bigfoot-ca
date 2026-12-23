// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestPoPStoredOrderLimitRejectsBeforePersistence(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "pop-order-size.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.ConfigurePoP(128, 128, 32769); err == nil {
				t.Fatal("transaction byte budget exceeded without refusal")
			}
			if err := db.ConfigurePoP(1, 1, 256); err != nil {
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
			key, err := mlkem.Generate(mlkem.MLKEM1024)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			publicKey, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			spki, err := mlkem.MarshalSPKI(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			order := &acme.Order{
				AccountID: "account", ProvisionerID: "provisioner",
				Status:    acme.StatusPending,
				ExpiresAt: time.Now().Add(time.Hour),
				Identifiers: []acme.Identifier{
					{Type: acme.DNS, Value: "example.test"},
					{Type: acme.PoP, Value: ""},
				},
				PoP: &acme.PoPOrderBinding{
					AccountKeyID: poPKeyID(t, accountPublic),
					SubjectSPKI:  spki, Profile: mlkem.MLKEM1024,
					ProvisionerName: "provisioner",
					OrderPayload:    sha256.Sum256([]byte("order-payload")),
				},
			}
			proof, err := popkem.NewChallenge(publicKey, []byte("order-payload"))
			if err != nil {
				t.Fatal(err)
			}
			popChallenge := &acme.Challenge{
				AccountID: "account", Type: acme.POP01,
				Status:              acme.StatusPending,
				Key:                 base64.RawURLEncoding.EncodeToString(spki),
				ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(proof.Ciphertext),
			}
			authorizations := []*acme.Authorization{
				{
					AccountID: "account", Identifier: order.Identifiers[0], ExpiresAt: order.ExpiresAt,
					Status: acme.StatusPending,
					Challenges: []*acme.Challenge{{
						AccountID: "account", Type: acme.DNS01,
						Status: acme.StatusPending,
					}},
				},
				{
					AccountID: "account", Identifier: order.Identifiers[1], ExpiresAt: order.ExpiresAt,
					Status:     acme.StatusPending,
					Challenges: []*acme.Challenge{popChallenge},
				},
			}
			manyIdentifiers := *order
			manyIdentifiers.Identifiers = make([]acme.Identifier,
				acme.MaxPoPIdentifiers+1)
			manyAuthorizations := make([]*acme.Authorization,
				len(manyIdentifiers.Identifiers))
			if err := db.CreatePoPOrder(context.Background(),
				&manyIdentifiers, manyAuthorizations,
				sha256.Sum256([]byte("proof"))); err == nil {
				t.Fatal("PoP order with too many identifiers was stored")
			}
			err = db.CreatePoPOrder(context.Background(), order,
				authorizations, proof.Verifier)
			if err == nil || !strings.Contains(err.Error(), "stored size") {
				t.Fatalf("oversized order result = %v", err)
			}
			if _, err := db.readPoPSlot(0); !nosql.IsErrNotFound(err) {
				t.Fatalf("rejected order occupied active slot: %v", err)
			}
		})
	}
}
