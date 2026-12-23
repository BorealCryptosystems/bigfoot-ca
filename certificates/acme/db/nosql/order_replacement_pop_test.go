// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestPoPReplacementReservesPredecessorAtomically(t *testing.T) {
	ctx := context.Background()
	db := newEABAccountTestDB(t)
	if err := db.ConfigurePoP(2, 2, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcilePoP(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	accountPublic := newPoPAccountKey(t)
	accountWire, err := json.Marshal(dbAccount{
		Key: accountPublic,
		ID:  "account", Status: acme.StatusValid,
		ProvisionerID: "provisioner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.db.Set(accountTable, []byte("account"), accountWire); err != nil {
		t.Fatal(err)
	}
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
	payload := []byte("replacement PoP order")
	proof, err := popkem.NewChallenge(publicKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	makeOrder := func() (*acme.Order, []*acme.Authorization) {
		identifiers := []acme.Identifier{
			{Type: acme.DNS, Value: "example.test"},
			{Type: acme.PoP, Value: ""},
		}
		order := &acme.Order{
			AccountID: "account", ProvisionerID: "provisioner",
			Status: acme.StatusPending, Replaces: "AQ.AQ",
			Identifiers: identifiers, ExpiresAt: time.Now().Add(time.Hour),
			PoP: &acme.PoPOrderBinding{
				AccountKeyID: poPKeyID(t, accountPublic),
				SubjectSPKI:  spki, Profile: mlkem.MLKEM512,
				ProvisionerName: "provisioner",
				OrderPayload:    sha256.Sum256(payload),
			},
		}
		authorizations := []*acme.Authorization{
			{
				AccountID: "account", Identifier: identifiers[0],
				Status: acme.StatusPending, ExpiresAt: order.ExpiresAt,
				Challenges: []*acme.Challenge{{
					AccountID: "account", Type: acme.DNS01,
					Status: acme.StatusPending,
				}},
			},
			{
				AccountID: "account", Identifier: identifiers[1],
				Status: acme.StatusPending, ExpiresAt: order.ExpiresAt,
				Challenges: []*acme.Challenge{{
					AccountID: "account", Type: acme.POP01,
					Status:              acme.StatusPending,
					Key:                 base64.RawURLEncoding.EncodeToString(spki),
					ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(proof.Ciphertext),
				}},
			},
		}
		return order, authorizations
	}
	order, authorizations := makeOrder()
	if err := db.CreatePoPOrderReplacing(ctx, order, authorizations,
		proof.Verifier, order.Replaces); err != nil {
		t.Fatal(err)
	}
	loaded, err := db.GetOrder(ctx, order.ID)
	if err != nil || loaded.Replaces != order.Replaces || loaded.PoP == nil {
		t.Fatalf("PoP replacement order was not persisted: %v", err)
	}
	other, otherAuthz := makeOrder()
	if err := db.CreatePoPOrderReplacing(ctx, other, otherAuthz,
		proof.Verifier, other.Replaces); err == nil {
		t.Fatal("duplicate PoP predecessor was accepted")
	} else if problem, ok := err.(*acme.Error); !ok ||
		problem.StatusCode() != 409 {
		t.Fatalf("duplicate PoP predecessor returned wrong problem: %v", err)
	}
	if err := db.ReconcilePoP(ctx, time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("expire PoP order: %v", err)
	}
	third, thirdAuthz := makeOrder()
	if err := db.CreatePoPOrderReplacing(ctx, third, thirdAuthz,
		proof.Verifier, third.Replaces); err != nil {
		t.Fatalf("invalid PoP order retained predecessor: %v", err)
	}
	invalid, err := db.GetOrder(ctx, order.ID)
	if err != nil || invalid.Status != acme.StatusInvalid {
		t.Fatalf("PoP expiration was not durable: %v", err)
	}
}
