// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/smallstep/nosql/database"
)

// These paths are configuration inputs only: the metadata initializer must
// neither load a signing key nor contact a cosigner. Stores are real nosql stores.
func mtcFamilyInitConfig(t *testing.T, driver string) *config.Config {
	t.Helper()
	cfg := configuredMTCRoleTestConfig(t)
	cfg.Address = "127.0.0.1:9000"
	cfg.DB = &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "authority.db")}
	m := cfg.MTC
	m.ViewStore = &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "view.db")}
	m.Laboratory = true
	m.LastLogNumber = 3
	m.MaxActiveLandmarks = 8
	m.SigningKey = "unused-signing-key.pem"
	m.GuardURL, m.MirrorURL = "https://127.0.0.1:8443", "https://127.0.0.1:8444"
	m.TransportRoot = "unused-root.pem"
	m.GuardClientCert, m.GuardClientKey = "unused-guard.crt", "unused-guard.key"
	m.MirrorClientCert, m.MirrorClientKey = "unused-mirror.crt", "unused-mirror.key"
	m.MaxEntries, m.MaxBatch, m.MaxOutstanding, m.CompletionPageSize = 8, 2, 2, 2
	second := &provisioner.Duration{Duration: time.Second}
	m.CheckpointInterval, m.LandmarkCadence, m.LandmarkInterval = second, second, second
	m.MaxLifetime, m.CompletionInterval, m.TransportTimeout = second, second, second
	m.TransportMaxRequestBytes, m.TransportMaxResponseBytes = 8192, 8192
	return cfg
}

func openFamilyInitStore(t *testing.T, cfg *db.Config) *db.DB {
	t.Helper()
	store, err := db.OpenForRole(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func TestMTCAuthorityFamilyInitialization(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := mtcFamilyInitConfig(t, driver)
			// Close the first owner before reopening; no parallel store owner.
			store, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err != nil {
				_ = store.Shutdown()
				t.Fatal(err)
			}
			family, err := openConfiguredMTCFamily(context.Background(), store, cfg.MTC)
			if err != nil {
				_ = store.Shutdown()
				t.Fatal(err)
			}
			identity, number, err := family.Current(context.Background())
			if err != nil || number != 1 {
				_ = store.Shutdown()
				t.Fatalf("wrong initial journal: %d, %v", number, err)
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			store = openFamilyInitStore(t, cfg.DB)
			if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
				t.Fatalf("reopen initialized family: %v", err)
			}
			reopened, err := openConfiguredMTCFamily(context.Background(), store, cfg.MTC)
			if err != nil {
				t.Fatal(err)
			}
			again, number, err := reopened.Current(context.Background())
			if err != nil || again != identity || number != 1 {
				t.Fatal("reopen changed family identity")
			}
			viewConfig, err := configuredMTCFamilyView(cfg.MTC, identity)
			if err != nil {
				t.Fatal(err)
			}
			view := openFamilyInitStore(t, cfg.MTC.ViewStore)
			views, err := cosign.OpenLocalFamilyViews(context.Background(), view, viewConfig)
			if err != nil {
				t.Fatal(err)
			}
			if err := views.Empty(context.Background(), 1); err != nil {
				t.Fatal(err)
			}
			raw, err := store.Get(authorityRoleTable, authorityRoleKey)
			if err != nil {
				t.Fatal(err)
			}
			var role authorityRoleRecord
			if err := json.Unmarshal(raw, &role); err != nil || role.Version != 3 || role.LogNumber != 1 || role.LastLogNumber != 3 {
				t.Fatal("role does not bind the configured family")
			}
			for _, mutate := range []func(*config.MTCConfig){
				func(m *config.MTCConfig) { m.LastLogNumber++ },
				func(m *config.MTCConfig) { m.MaxEntries++ },
				func(m *config.MTCConfig) { m.LastLogNumber, m.MaxActiveLandmarks = 0, 0 },
			} {
				changed := *cfg
				m := *cfg.MTC
				mutate(&m)
				changed.MTC = &m
				if err := ensureAuthorityRole(store, &changed, &options{}); err == nil {
					t.Fatal("changed family configuration adopted an existing store")
				}
			}
			if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err == nil {
				t.Fatal("initialized family bootstrapped again")
			}
			unchanged, err := store.Get(authorityRoleTable, authorityRoleKey)
			if err != nil || !bytes.Equal(raw, unchanged) {
				t.Fatal("refused configuration changed the role")
			}
		})
	}
}

func TestMTCAuthorityFamilyOrphanRefusal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := mtcFamilyInitConfig(t, driver)
			if _, err := prepareNewLocalMTCFamily(cfg); err != nil {
				t.Fatal(err)
			}
			store := openFamilyInitStore(t, cfg.DB)
			if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err == nil {
				t.Fatal("orphan independent view adopted with a fresh UUID")
			}
			if err := ensureUnusedLocalAuthorityStore(store); err != nil {
				t.Fatalf("failed preparation published authority data: %v", err)
			}
		})
	}
}

func TestMTCAuthorityFamilyMissingCatalog(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := mtcFamilyInitConfig(t, driver)
			store := openFamilyInitStore(t, cfg.DB)
			if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err != nil {
				t.Fatal(err)
			}
			table, key := []byte("mtc_family_catalog"), []byte("catalog")
			if err := store.Del(table, key); err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
				t.Fatal("missing catalog accepted")
			}
			if _, err := store.Get(table, key); !database.IsErrNotFound(err) {
				t.Fatalf("missing catalog recreated: %v", err)
			}
		})
	}
}

func TestMTCAuthorityFamilyCapabilitySelection(t *testing.T) {
	for _, driver := range []string{"mysql", "postgresql"} {
		cfg := mtcFamilyInitConfig(t, driver)
		if err := cfg.MTC.ValidateLogFamily(cfg.DB); err != nil {
			t.Fatalf("shared nosql family capability refused: %v", err)
		}
	}
	cfg := mtcFamilyInitConfig(t, "unknown")
	if err := cfg.MTC.ValidateLogFamily(cfg.DB); err == nil {
		t.Fatal("unknown nosql transaction scope accepted")
	}
}

func TestMTCAuthoritySingleLogRefusesFamily(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := mtcFamilyInitConfig(t, driver)
			cfg.MTC.LastLogNumber, cfg.MTC.MaxActiveLandmarks = 0, 0
			store := openFamilyInitStore(t, cfg.DB)
			if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
				t.Fatal(err)
			}
			cfg.MTC.LastLogNumber, cfg.MTC.MaxActiveLandmarks = 3, 8
			if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
				t.Fatal("single journal silently converted to a family")
			}
		})
	}
}
