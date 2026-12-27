// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"testing"

	"github.com/smallstep/nosql/database"
)

func TestACMEStoreCapabilities(t *testing.T) {
	for _, store := range []*DB{nil, {}, {DB: &database.NotSupportedDB{}},
		{sqlSchemaValidationOnly: true}, {DB: &database.NotSupportedDB{}, sqlSchemaValidationOnly: true}} {
		if store.ACMEAccountKeyRolloverSupported() || store.ACMEMTCLifecycleSupported() ||
			store.ACMEPoPSupported() {
			t.Fatal("missing store accepted for an ACME transaction")
		}
	}
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store := openCRLTestDB(t, crlTestConfig(t, driver))
			t.Cleanup(func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			if !store.ACMEAccountKeyRolloverSupported() || !store.ACMEMTCLifecycleSupported() ||
				!store.ACMEPoPSupported() {
				t.Fatal("local transactional store was refused")
			}
		})
	}
}
