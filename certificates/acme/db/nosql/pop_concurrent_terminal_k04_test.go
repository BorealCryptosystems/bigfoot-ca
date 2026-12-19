// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
)

// The result of a name challenge may arrive while the maintenance worker
// expires the order. Neither ordering may revive the order or retain V.
func TestK04PoPExpiryAndIdentifierResultConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "acme.db"))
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
			if err := db.CreateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			order, err := createK04MaintenanceOrder(t, db,
				account.ID, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			dnsAuthz, err := db.GetAuthorization(context.Background(),
				order.AuthorizationIDs[0])
			if err != nil || len(dnsAuthz.Challenges) != 1 {
				t.Fatalf("name authorization is unavailable: %v", err)
			}
			result := *dnsAuthz.Challenges[0]
			result.AuthorizationID = dnsAuthz.ID
			result.Status = acme.StatusValid

			start := make(chan struct{})
			var group sync.WaitGroup
			var sweepErr, resultErr error
			group.Add(2)
			go func() {
				defer group.Done()
				<-start
				sweepErr = db.SweepPoPBatch(context.Background(),
					now.Add(2*time.Hour), 0, 1)
			}()
			go func() {
				defer group.Done()
				<-start
				resultErr = db.UpdateChallenge(context.Background(), &result)
			}()
			close(start)
			group.Wait()
			if sweepErr != nil {
				t.Fatalf("expiry sweep failed: %v", sweepErr)
			}
			// A result committed before expiry may succeed. A result arriving
			// after the sweep must be rejected. Both orders end invalid.
			if resultErr != nil && !strings.Contains(resultErr.Error(),
				"no longer pending") {
				t.Fatalf("unexpected name result refusal: %v", resultErr)
			}
			storedOrder, err := db.GetOrder(context.Background(), order.ID)
			if err != nil || storedOrder.Status != acme.StatusInvalid {
				t.Fatalf("expired order was revived: %v", err)
			}
			popAuthz, err := db.getDBAuthz(context.Background(),
				order.AuthorizationIDs[1])
			if err != nil || len(popAuthz.ChallengeIDs) != 1 {
				t.Fatalf("PoP authorization is unavailable: %v", err)
			}
			popChallenge, err := db.getDBChallenge(context.Background(),
				popAuthz.ChallengeIDs[0])
			if err != nil || len(popChallenge.PoPVerifier) != 0 {
				t.Fatalf("expired verifier was retained: %v", err)
			}
			if _, err := db.readPoPSlot(0); !nosql.IsErrNotFound(err) {
				t.Fatalf("expired order retained capacity: %v", err)
			}
			if err := db.UpdateChallenge(context.Background(), &result); err == nil {
				t.Fatal("late name result revived an expired order")
			}
		})
	}
}
