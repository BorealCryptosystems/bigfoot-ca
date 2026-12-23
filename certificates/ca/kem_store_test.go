// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestKEMStoreIdentityAndPublication(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg, err := config.LoadConfiguration("testdata/ca.json")
			if err != nil {
				t.Fatal(err)
			}
			cfg.DB = &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "ca.db")}
			cfg.ACMEPoP = &config.ACMEPoPConfig{MaxActiveOrders: 2, MaxActivePerAccount: 1, MaxStoredOrderBytes: 32 << 10, SweepBatchSize: 1, SweepIntervalSeconds: 30}
			const id = "4b06747d-cb33-498e-88ed-c38c660bcb8a"
			cfg.AuthorityConfig.AuthorityID = id
			if instance, err := New(cfg); err == nil {
				_ = instance.Stop()
				t.Fatal("absent store bootstrapped")
			}
			if _, err := os.Stat(cfg.DB.DataSource); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("ordinary startup created a store")
			}
			store, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := store.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			create := &options{initializeKEMStore: true}
			if err := ensureAuthorityRole(store, cfg, create); err != nil {
				t.Fatal(err)
			}
			if err := CheckKEMStore(store, cfg); err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, create); err == nil {
				t.Fatal("second initialization succeeded")
			}
			original, err := store.Get(authorityRoleTable, authorityRoleKey)
			if err != nil {
				t.Fatal(err)
			}
			reject := func(expected []byte) {
				t.Helper()
				if ensureAuthorityRole(store, cfg, &options{}) == nil || CheckKEMStore(store, cfg) == nil {
					t.Fatal("invalid role accepted")
				}
				got, err := store.Get(authorityRoleTable, authorityRoleKey)
				if err != nil || !bytes.Equal(got, expected) {
					t.Fatal("refusal rewrote role")
				}
			}
			cfg.AuthorityConfig.AuthorityID = "67ab06ef-e132-4ae9-a075-2beaa24a92b2"
			reject(original)
			cfg.AuthorityConfig.AuthorityID = id
			var role authorityRoleRecord
			if err := json.Unmarshal(original, &role); err != nil {
				t.Fatal(err)
			}
			for _, version := range []string{"", "bigfoot-kem-99"} {
				role.KEMSchema = version
				wire, err := json.Marshal(role)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set(authorityRoleTable, authorityRoleKey, wire); err != nil {
					t.Fatal(err)
				}
				reject(wire)
			}
			if err := store.Del(authorityRoleTable, authorityRoleKey); err != nil {
				t.Fatal(err)
			}
			if ensureAuthorityRole(store, cfg, &options{}) == nil || ensureAuthorityRole(store, cfg, create) == nil {
				t.Fatal("lost marker recreated over partial state")
			}
		})
	}
}
