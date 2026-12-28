// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestACMEAdapterStoreCapabilities(t *testing.T) {
	for _, store := range []storage.DB{nil, &database.NotSupportedDB{}, &authoritydb.DB{}, (*authoritydb.DB)(nil)} {
		adapter := newWithExistingTables(store)
		if adapter.accountKeyRollover || adapter.mtcLifecycleSupported || adapter.popSupported ||
			adapter.slhFinalizationSupported || adapter.sqlShared {
			t.Fatal("missing store accepted by ACME adapter")
		}
	}
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "capabilities.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			for _, handle := range []storage.DB{store, &authoritydb.DB{DB: store}} {
				adapter := newWithExistingTables(handle)
				if !adapter.accountKeyRollover || !adapter.mtcLifecycleSupported || !adapter.popSupported ||
					!adapter.slhFinalizationSupported || adapter.sqlShared {
					t.Fatal("local capabilities were lost through the authority wrapper")
				}
				if adapter.db != handle {
					t.Fatal("ACME replaced the owning transaction handle")
				}
			}
		})
	}
}
