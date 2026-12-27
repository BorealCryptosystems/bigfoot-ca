// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type classicOnlyPoPBackend struct{ nosql.DB }

func (*classicOnlyPoPBackend) ACMEPoPSupported() bool { return false }

func (store *classicOnlyPoPBackend) GetBounded(table, key []byte,
	limit int,
) ([]byte, error) {
	return store.DB.(boundedPointGetter).GetBounded(table, key, limit)
}

func TestClassicDeactivationWithoutPoPKeepsAccountWrite(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2", "unsupported"} {
		t.Run(driver, func(t *testing.T) {
			storeDriver := driver
			if driver == "unsupported" {
				storeDriver = "bbolt"
			}
			store, err := nosql.New(storeDriver,
				filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			var backend nosql.DB = store
			if driver == "unsupported" {
				backend = &classicOnlyPoPBackend{DB: store}
			}
			db, err := New(backend)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(dbAccount{
				ID: "classic", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(accountTable, []byte("classic"), encoded); err != nil {
				t.Fatal(err)
			}
			account, err := db.GetAccount(context.Background(), "classic")
			if err != nil {
				t.Fatal(err)
			}
			account.Status = acme.StatusDeactivated
			if err := db.UpdateAccount(context.Background(), account); err != nil {
				t.Fatal(err)
			}
			persisted, err := db.GetAccount(context.Background(), "classic")
			if err != nil || persisted.Status != acme.StatusDeactivated {
				t.Fatalf("classic account deactivation failed: %v", err)
			}
			if _, err := store.Get(popAccountActiveTable,
				[]byte("classic")); !nosql.IsErrNotFound(err) {
				t.Fatalf("classic deactivation created a PoP account index: %v", err)
			}
			if _, err := store.Get(popMetadataTable,
				[]byte("slotCapacity")); !nosql.IsErrNotFound(err) {
				t.Fatalf("classic deactivation created PoP metadata: %v", err)
			}
		})
	}
}

func TestPoPGlobalCorruptionPreservesClassicDeactivation(t *testing.T) {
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
			if err := db.ConfigurePoP(2, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
				t.Fatal(err)
			}
			account, err := json.Marshal(dbAccount{
				ID: "classic", Status: acme.StatusValid,
				ProvisionerID: "provisioner",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(accountTable, []byte("classic"), account); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(popActiveTable, popSlotKey(1),
				[]byte("corrupt foreign slot")); err != nil {
				t.Fatal(err)
			}
			current, err := db.GetAccount(context.Background(), "classic")
			if err != nil {
				t.Fatal(err)
			}
			current.Status = acme.StatusDeactivated
			if err := db.UpdateAccount(context.Background(), current); err != nil {
				t.Fatalf("classic account deactivation was blocked by PoP corruption: %v", err)
			}
			persisted, err := db.GetAccount(context.Background(), "classic")
			if err != nil || persisted.Status != acme.StatusDeactivated {
				t.Fatalf("deactivation was not durable: %v", err)
			}
			if err := db.ReconcilePoP(context.Background(), time.Now()); err == nil {
				t.Fatal("corrupt PoP slot was reconciled")
			}
			if db.popReady {
				t.Fatal("failed reconciliation left PoP admission open")
			}
			reopened, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			persisted, err = reopened.GetAccount(context.Background(), "classic")
			if err != nil || persisted.Status != acme.StatusDeactivated {
				t.Fatalf("reopened adapter lost account deactivation: %v", err)
			}
			if err := reopened.ConfigurePoP(2, 1, 32<<10); err == nil {
				t.Fatal("restart admitted the corrupt PoP index")
			}
		})
	}
}

// GetBoundedContext exposes the real store's read capability without changing
// this fixture's injected mutation behavior.
func (store *classicOnlyPoPBackend) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return store.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

// UpdateContext keeps the real context-aware transaction available while only
// the independent PoP capability is hidden by this fixture.
func (store *classicOnlyPoPBackend) UpdateContext(ctx context.Context, tx *database.Tx) error {
	return store.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
}
