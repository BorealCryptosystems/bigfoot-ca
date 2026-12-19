// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
)

func TestK04PoPCapacityMaximaOnRealStores(t *testing.T) {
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
			if err := db.ConfigurePoP(config.MaxPoPActiveOrders,
				config.MaxPoPActiveOrders, 32<<10); err == nil {
				t.Fatal("per-account capacity above the product limit was accepted")
			}
			if err := db.ConfigurePoP(config.MaxPoPActiveOrders,
				config.MaxPoPAccountOrders, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			accounts := make([]*acme.Account, 0, 3)
			for range 3 {
				key, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
					"sig", "", 0)
				if err != nil {
					t.Fatal(err)
				}
				publicKey := key.Public()
				account := &acme.Account{
					Key: &publicKey, Status: acme.StatusValid,
					ProvisionerID: "provisioner", ProvisionerName: "provisioner",
				}
				if err := db.CreateAccount(context.Background(), account); err != nil {
					t.Fatal(err)
				}
				accounts = append(accounts, account)
			}
			expires := time.Now().Add(time.Hour)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			started := time.Now()
			var firstOrder, lastOrder *acme.Order
			maxStoredOrderBytes := 0
			for accountIndex, account := range accounts[:2] {
				for index := 0; index < config.MaxPoPAccountOrders; index++ {
					order, err := createK04MaintenanceOrder(t, db,
						account.ID, expires)
					if err != nil {
						t.Fatalf("account %d order %d: %v", accountIndex, index, err)
					}
					if firstOrder == nil {
						firstOrder = order
					}
					lastOrder = order
					stored, err := store.Get(orderCoreV3Table, []byte(order.ID))
					if err != nil {
						t.Fatal(err)
					}
					if len(stored) > maxStoredOrderBytes {
						maxStoredOrderBytes = len(stored)
					}
				}
				if accountIndex == 0 {
					refused, err := createK04MaintenanceOrder(t, db,
						account.ID, expires)
					if err == nil || !strings.Contains(err.Error(),
						"ACME PoP active order capacity is exhausted") || refused.ID != "" {
						t.Fatalf("per-account saturation was not diagnosed: %v", err)
					}
					index, err := db.readPoPCapacityIndex()
					if err != nil || len(index.Members) != 128 ||
						index.AccountCounts[account.ID] != 128 || index.firstFree() < 0 {
						t.Fatalf("per-account refusal changed global capacity: %v", err)
					}
				}
			}
			refused, err := createK04MaintenanceOrder(t, db,
				accounts[2].ID, expires)
			if err == nil || !strings.Contains(err.Error(),
				"ACME PoP active order capacity is exhausted") || refused.ID != "" {
				t.Fatalf("global saturation was not diagnosed: %v", err)
			}
			index, err := db.readPoPCapacityIndex()
			if err != nil || len(index.Members) != 256 ||
				index.AccountCounts[accounts[0].ID] != 128 ||
				index.AccountCounts[accounts[1].ID] != 128 || index.firstFree() != -1 {
				t.Fatalf("global refusal changed capacity index: %v", err)
			}
			for slot := 0; slot < 256; slot++ {
				if _, err := db.readPoPSlot(slot); err != nil {
					t.Fatalf("active slot %d disappeared: %v", slot, err)
				}
			}
			for _, order := range []*acme.Order{firstOrder, lastOrder} {
				stored, err := db.GetOrder(context.Background(), order.ID)
				if err != nil || stored.Status != acme.StatusPending {
					t.Fatalf("active order changed under saturation: %v", err)
				}
			}
			classic := &acme.Order{
				AccountID: accounts[2].ID, ProvisionerID: "provisioner",
				Status: acme.StatusPending, ExpiresAt: expires,
				Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "classic.example.test"}},
			}
			if err := db.CreateOrder(context.Background(), classic); err != nil {
				t.Fatalf("PoP maximum blocked classic ACME: %v", err)
			}
			accounts[0].Status = acme.StatusDeactivated
			deactivationStarted := time.Now()
			if err := db.UpdateAccount(context.Background(), accounts[0]); err != nil {
				t.Fatalf("128-order deactivation exceeded write budget: %v", err)
			}
			deactivationElapsed := time.Since(deactivationStarted)
			inactive, err := db.GetAccount(context.Background(), accounts[0].ID)
			if err != nil || inactive.Status != acme.StatusDeactivated {
				t.Fatalf("account deactivation was not immediately durable: %v", err)
			}
			if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatalf("deactivated account cleanup failed: %v", err)
			}
			index, err = db.readPoPCapacityIndex()
			if err != nil || len(index.Members) != 128 ||
				index.AccountCounts[accounts[0].ID] != 0 ||
				index.AccountCounts[accounts[1].ID] != 128 {
				t.Fatalf("deactivation did not release 128 PoP slots: %v", err)
			}
			firstAuthz, err := db.getDBAuthz(context.Background(),
				firstOrder.AuthorizationIDs[1])
			if err != nil {
				t.Fatal(err)
			}
			firstChallenge, err := db.getDBChallenge(context.Background(),
				firstAuthz.ChallengeIDs[0])
			if err != nil || len(firstChallenge.PoPVerifier) != 0 {
				t.Fatalf("deactivation retained a PoP verifier: %v", err)
			}
			runtime.ReadMemStats(&after)
			t.Logf("driver=%s active=%d perAccount=%d configuredOrderBytes=%d observedMaxOrderBytes=%d fullTestElapsed=%s deactivationElapsed=%s cumulativeAllocated=%d bytes",
				driver, config.MaxPoPActiveOrders, config.MaxPoPAccountOrders,
				32<<10, maxStoredOrderBytes, time.Since(started),
				deactivationElapsed, after.TotalAlloc-before.TotalAlloc)
		})
	}
}
