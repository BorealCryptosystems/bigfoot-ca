// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func newPoPAccountKey(t *testing.T) *jose.JSONWebKey {
	t.Helper()
	key, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	return &public
}

func poPKeyID(t *testing.T, key *jose.JSONWebKey) string {
	t.Helper()
	id, err := acme.KeyToID(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPoPAccountRollover(t *testing.T) {
	for _, scenario := range []string{"before", "restored", "during", "foreign", "generation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			db := newEABAccountTestDB(t)
			if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(ctx, time.Now()); err != nil {
				t.Fatal(err)
			}
			original, replacement := newPoPAccountKey(t), newPoPAccountKey(t)
			auth := &acme.Account{
				Status: acme.StatusValid, Key: original,
				ProvisionerID: "provisioner", ProvisionerName: "provisioner",
			}
			if err := db.CreateAccount(ctx, auth); err != nil {
				t.Fatal(err)
			}
			order, authorizations, _ := prepareK04MaintenanceOrder(t, auth.ID, time.Now().Add(time.Hour))
			order.PoP.AccountKeyID = poPKeyID(t, original)
			proof := make([]byte, sha256.Size)
			proof[0] = 1
			verifier := sha256.Sum256(proof)
			if err := db.CreatePoPOrder(ctx, order, authorizations, verifier); err != nil {
				t.Fatal(err)
			}
			azID, chID := authorizations[1].ID, authorizations[1].Challenges[0].ID
			authenticated := *auth
			roll := func() error { return db.UpdateAccountKey(ctx, auth.ID, original, replacement) }
			verify := func() (*acme.Challenge, error) {
				return db.VerifyPoPChallenge(ctx, &authenticated, azID, chID, proof)
			}
			var issued *acme.Challenge
			var verifyErr error
			switch scenario {
			case "before", "restored":
				if err := roll(); err != nil {
					t.Fatal(err)
				}
				if scenario == "restored" {
					if err := db.UpdateAccountKey(ctx, auth.ID, replacement, original); err != nil {
						t.Fatal(err)
					}
					active, err := db.GetAccount(ctx, auth.ID)
					if err != nil || active.KeyGeneration != 2 {
						t.Fatalf("rollover generation not advanced: %v", err)
					}
					if _, err := db.VerifyPoPChallenge(ctx, active, azID, chID, proof); err == nil {
						t.Fatal("a restored key consumed a proof from an earlier generation")
					}
				}
				issued, verifyErr = verify()
			case "foreign":
				authenticated.Key = replacement
				issued, verifyErr = verify()
			case "generation":
				authenticated.KeyGeneration++
				issued, verifyErr = verify()
			case "during":
				start := make(chan struct{})
				var wg sync.WaitGroup
				var rollErr error
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					rollErr = roll()
				}()
				go func() {
					defer wg.Done()
					<-start
					issued, verifyErr = verify()
				}()
				close(start)
				wg.Wait()
				if rollErr != nil {
					t.Fatal(rollErr)
				}
			}
			stored, err := db.getPoPDBChallenge(ctx, chID)
			if err != nil {
				t.Fatal(err)
			}
			if verifyErr == nil {
				if scenario != "during" || issued == nil || issued.Status != acme.StatusValid ||
					stored.Status != acme.StatusValid || len(stored.PoPVerifier) != 0 {
					t.Fatal("invalid proof acceptance or incomplete consumption")
				}
				return
			}
			if stored.Status != acme.StatusPending || string(stored.PoPVerifier) != string(verifier[:]) {
				t.Fatal("rejected request consumed or changed the verifier")
			}
		})
	}
}
