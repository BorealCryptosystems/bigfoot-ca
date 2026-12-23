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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestK04PoPWriteBudgetNearMaximum(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "budget.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			database, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			const storedOrderLimit = 32 << 10
			if err := database.ConfigurePoP(256, 128,
				storedOrderLimit+1); err == nil {
				t.Fatal("configuration above the 4 MiB write budget was accepted")
			}
			if err := database.ConfigurePoP(256, 128,
				storedOrderLimit); err != nil {
				t.Fatal(err)
			}
			if err := database.ReconcilePoP(context.Background(),
				time.Now()); err != nil {
				t.Fatal(err)
			}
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
			expires := time.Now().Add(time.Hour)
			var totalOrderBytes int
			var firstID string
			started := time.Now()
			for index := 0; index < config.MaxPoPAccountOrders; index++ {
				order, authorizations, verifier := prepareK04LargeOrder(t,
					mlkem.MLKEM1024, account.ID, expires, storedOrderLimit)
				order.PoP.AccountKeyID = poPKeyID(t, account.Key)
				if err := database.CreatePoPOrder(context.Background(), order,
					authorizations, verifier); err != nil {
					t.Fatalf("large order %d: %v", index, err)
				}
				if firstID == "" {
					firstID = order.ID
				}
				encoded, err := store.Get(orderCoreV3Table, []byte(order.ID))
				if err != nil || len(encoded) < 28<<10 ||
					len(encoded) > storedOrderLimit {
					t.Fatalf("order %d is outside near-budget range: %d, %v",
						index, len(encoded), err)
				}
				totalOrderBytes += len(encoded)
			}
			index, err := database.readPoPCapacityIndex()
			if err != nil || index.AccountCounts[account.ID] != 128 {
				t.Fatalf("near-budget orders were not indexed: %v", err)
			}
			account.Status = acme.StatusDeactivated
			deactivationStarted := time.Now()
			if err := database.UpdateAccount(context.Background(), account); err != nil {
				t.Fatalf("near-budget deactivation failed: %v", err)
			}
			deactivationDuration := time.Since(deactivationStarted)
			inactive, err := database.GetAccount(context.Background(), account.ID)
			if err != nil || inactive.Status != acme.StatusDeactivated {
				t.Fatalf("near-budget deactivation was not durable: %v", err)
			}
			if err := database.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatalf("near-budget cleanup failed: %v", err)
			}
			index, err = database.readPoPCapacityIndex()
			if err != nil || index.AccountCounts[account.ID] != 0 ||
				len(index.Members) != 0 {
				t.Fatalf("near-budget deactivation retained slots: %v", err)
			}
			order, err := database.GetOrder(context.Background(), firstID)
			if err != nil || order.Status != acme.StatusInvalid {
				t.Fatalf("near-budget first order stayed active: %v", err)
			}
			for _, profile := range []mlkem.Profile{
				mlkem.MLKEM512, mlkem.MLKEM768,
			} {
				otherKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
					"sig", "", 0)
				if err != nil {
					t.Fatal(err)
				}
				otherPublic := otherKey.Public()
				other := &acme.Account{
					Key: &otherPublic, Status: acme.StatusValid,
					ProvisionerID: "provisioner", ProvisionerName: "provisioner",
				}
				if err := database.CreateAccount(context.Background(), other); err != nil {
					t.Fatal(err)
				}
				large, authorizations, verifier := prepareK04LargeOrder(t,
					profile, other.ID, expires, storedOrderLimit)
				large.PoP.AccountKeyID = poPKeyID(t, other.Key)
				if err := database.CreatePoPOrder(context.Background(), large,
					authorizations, verifier); err != nil {
					t.Fatalf("profile %s near-limit order: %v", profile, err)
				}
				encoded, err := store.Get(orderCoreV3Table, []byte(large.ID))
				if err != nil || len(encoded) < 28<<10 {
					t.Fatalf("profile %s order size: %d, %v",
						profile, len(encoded), err)
				}
				t.Logf("profile=%s storedOrderBytes=%d", profile, len(encoded))
			}
			t.Logf("driver=%s profile=ML-KEM-1024 orders=%d totalStoredOrderBytes=%d totalElapsed=%s deactivationElapsed=%s",
				driver, config.MaxPoPAccountOrders, totalOrderBytes,
				time.Since(started), deactivationDuration)
		})
	}
}

func prepareK04LargeOrder(t *testing.T, profile mlkem.Profile,
	accountID string, expires time.Time, limit int,
) (*acme.Order, []*acme.Authorization, [sha256.Size]byte) {
	t.Helper()
	key, err := mlkem.Generate(profile)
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
	order := &acme.Order{
		AccountID: accountID, ProvisionerID: "provisioner",
		Status: acme.StatusPending, ExpiresAt: expires,
		PoP: &acme.PoPOrderBinding{
			SubjectSPKI: spki, Profile: profile,
			ProvisionerName: "provisioner",
		},
	}
	selected := false
	for labelLength := 63; labelLength >= 40; labelLength-- {
		identifiers := make([]acme.Identifier, 0, acme.MaxPoPIdentifiers)
		label := strings.Repeat("a", labelLength)
		for index := 0; index < acme.MaxPoPIdentifiers-1; index++ {
			identifiers = append(identifiers, acme.Identifier{
				Type: acme.DNS,
				Value: fmt.Sprintf("n%03d.%s.%s.%s.test", index,
					label, label, label),
			})
		}
		identifiers = append(identifiers, acme.Identifier{Type: acme.PoP})
		order.Identifiers = identifiers
		projected := dbOrder{
			ID: strings.Repeat("0", idLen), AccountID: accountID,
			ProvisionerID: "provisioner", Identifiers: identifiers,
			AuthorizationIDs: make([]string, len(identifiers)),
			Status:           acme.StatusPending, ExpiresAt: expires,
			CreatedAt: time.Now().UTC(), PoP: order.PoP,
		}
		for index := range projected.AuthorizationIDs {
			projected.AuthorizationIDs[index] = strings.Repeat("0", idLen)
		}
		encoded, err := json.Marshal(projected)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) <= limit-256 {
			selected = true
			break
		}
	}
	if !selected || len(order.Identifiers) != acme.MaxPoPIdentifiers {
		t.Fatal("no valid large PoP order was constructed")
	}
	payload, err := json.Marshal(order.Identifiers)
	if err != nil {
		t.Fatal(err)
	}
	order.PoP.OrderPayload = sha256.Sum256(payload)
	proof, err := popkem.NewChallenge(public, payload)
	if err != nil {
		t.Fatal(err)
	}
	authorizations := make([]*acme.Authorization, 0,
		len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		challenge := &acme.Challenge{
			AccountID: accountID, Status: acme.StatusPending,
		}
		if identifier.Type == acme.PoP {
			challenge.Type = acme.POP01
			challenge.Key = base64.RawURLEncoding.EncodeToString(spki)
			challenge.ChallengeCiphertext = base64.RawURLEncoding.EncodeToString(
				proof.Ciphertext)
		} else {
			challenge.Type = acme.DNS01
		}
		authorizations = append(authorizations, &acme.Authorization{
			AccountID: accountID, Identifier: identifier,
			Status: acme.StatusPending, ExpiresAt: expires,
			Challenges: []*acme.Challenge{challenge},
		})
	}
	return order, authorizations, proof.Verifier
}
