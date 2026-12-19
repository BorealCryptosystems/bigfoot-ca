// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func TestPoPVersionedCapacityRejectsCorruptionWithoutBlockingClassic(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver,
				filepath.Join(t.TempDir(), "migration.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			database, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(popMetadataTable,
				[]byte("slotCapacity"), []byte("2")); err != nil {
				t.Fatal(err)
			}
			if err := database.ConfigurePoP(2, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			value, err := store.Get(popMetadataTable, []byte("slotCapacity"))
			if err != nil || string(value) != "v2:2" {
				t.Fatalf("capacity was not versioned: %q, %v", value, err)
			}
			if _, err := strconv.Atoi(string(value)); err == nil {
				t.Fatal("older decimal parser accepted the v2 format")
			}
			if _, err := database.readPoPGeneration(); err != nil {
				t.Fatal(err)
			}
			if _, err := database.readPoPCapacityIndex(); err != nil {
				t.Fatal(err)
			}
			if err := database.ReconcilePoP(context.Background(),
				time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(popMetadataTable,
				[]byte(popIndexKey), []byte("{broken")); err != nil {
				t.Fatal(err)
			}
			reopened, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.ConfigurePoP(2, 1, 32<<10); err == nil {
				t.Fatal("corrupt capacity index was admitted")
			}
			classic := &acme.Order{
				AccountID: "classic", ProvisionerID: "classic",
				Status:    acme.StatusPending,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := reopened.CreateOrder(context.Background(), classic); err != nil {
				t.Fatalf("PoP corruption blocked a classic order: %v", err)
			}
		})
	}
}
