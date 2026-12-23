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

func TestK04ClassicOrderAndPoPContention(t *testing.T) {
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
			const count = 8
			if err := database.ConfigurePoP(count, count, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := database.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			key, err := jose.GenerateJWK("EC", "P-256", jose.ES256, "sig", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			publicKey := key.Public()
			account := &acme.Account{
				Key: &publicKey, Status: acme.StatusValid,
				ProvisionerID: "provisioner", ProvisionerName: "provisioner",
			}
			if err := database.CreateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			type prepared struct {
				order          *acme.Order
				authorizations []*acme.Authorization
				verifier       [32]byte
			}
			popOrders := make([]prepared, count)
			for index := range popOrders {
				popOrders[index].order, popOrders[index].authorizations,
					popOrders[index].verifier = prepareK04MaintenanceOrder(t,
					account.ID, time.Now().Add(time.Hour))
				popOrders[index].order.PoP.AccountKeyID = poPKeyID(t, account.Key)
			}
			started := make(chan struct{})
			var wg sync.WaitGroup
			classicOrders := make([]*acme.Order, count)
			classicErrors := make([]error, count)
			popErrors := make([]error, count)
			classicDurations := make([]time.Duration, count)
			popDurations := make([]time.Duration, count)
			wg.Add(2 * count)
			for index := 0; index < count; index++ {
				go func(index int) {
					defer wg.Done()
					<-started
					order := &acme.Order{
						AccountID: account.ID, ProvisionerID: "provisioner",
						Status:      acme.StatusPending,
						ExpiresAt:   time.Now().Add(time.Hour),
						Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
					}
					begin := time.Now()
					classicErrors[index] = database.CreateOrder(context.Background(), order)
					classicDurations[index] = time.Since(begin)
					classicOrders[index] = order
				}(index)
				go func(index int) {
					defer wg.Done()
					<-started
					begin := time.Now()
					popErrors[index] = database.CreatePoPOrder(context.Background(),
						popOrders[index].order, popOrders[index].authorizations,
						popOrders[index].verifier)
					popDurations[index] = time.Since(begin)
				}(index)
			}
			close(started)
			wg.Wait()
			for index := 0; index < count; index++ {
				if classicErrors[index] != nil || popErrors[index] != nil {
					t.Fatalf("concurrent pair %d: classic=%v PoP=%v",
						index, classicErrors[index], popErrors[index])
				}
				stored, err := database.GetOrder(context.Background(),
					classicOrders[index].ID)
				if err != nil || stored.Status != acme.StatusReady &&
					stored.Status != acme.StatusPending || stored.PoP != nil {
					t.Fatalf("classic order %d changed: status=%s PoP=%v err=%v",
						index, stored.Status, stored.PoP, err)
				}
				stored, err = database.GetOrder(context.Background(),
					popOrders[index].order.ID)
				if err != nil || stored.Status != acme.StatusPending ||
					stored.PoP == nil {
					t.Fatalf("PoP order %d changed: %v", index, err)
				}
			}
			t.Logf("driver=%s parallelClassic=%d parallelPoP=%d classicDurations=%v popDurations=%v",
				driver, count, count, classicDurations, popDurations)
			if _, err := createK04MaintenanceOrder(t, database,
				account.ID, time.Now().Add(time.Hour)); err == nil ||
				!strings.Contains(err.Error(), "capacity is exhausted") {
				t.Fatalf("PoP capacity was not diagnosed: %v", err)
			}
			order := &acme.Order{
				AccountID: account.ID, ProvisionerID: "provisioner",
				Status: acme.StatusPending, ExpiresAt: time.Now().Add(time.Hour),
				Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "example.test"}},
			}
			if err := database.CreateOrder(context.Background(), order); err != nil {
				t.Fatalf("PoP saturation blocked classic order: %v", err)
			}
		})
	}
}
