// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/smallstep/nosql/database"
)

func newLocalConfig(t *testing.T, driver string) *config.Config {
	t.Helper()
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "authority.db")}
	return cfg
}

func TestLocalStoreLossAndRetirement(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := newLocalConfig(t, driver)
			path := cfg.DB.DataSource
			rejectAbsent := func() {
				t.Helper()
				if ca, err := New(cfg); err == nil {
					_ = ca.Stop()
					t.Fatal("missing store accepted")
				}
				if auth, err := NewOfflineAuthority(cfg); err == nil {
					_ = auth.Shutdown()
					t.Fatal("offline issuance opened a missing store")
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refused startup created a database")
				}
			}
			rejectAbsent()
			cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 = strings.Repeat("1", 64)
			if ca, err := New(cfg, WithLocalStoreInitialization(true)); err == nil {
				_ = ca.Stop()
				t.Fatal("retired authority allowed fresh bootstrap")
			}
			cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 = ""
			rejectAbsent()
			instance, err := New(cfg, WithLocalStoreInitialization(true))
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := pemutil.ReadCertificate(cfg.IntermediateCert)
			if err != nil {
				t.Fatal(err)
			}
			store := instance.auth.GetDatabase().(*db.DB)
			role, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
			if err != nil || !bytes.Contains(role, []byte("bigfoot-local-1")) {
				t.Fatal("missing local schema")
			}
			if err := store.CheckIssuerRetirement(issuer.Raw, issuer.RawSubjectPublicKeyInfo, true); err != nil {
				t.Fatal(err)
			}
			if err := instance.Stop(); err != nil {
				t.Fatal(err)
			}
			if ca, err := New(cfg, WithLocalStoreInitialization(true)); err == nil {
				_ = ca.Stop()
				t.Fatal("existing store initialized twice")
			}
			if err := os.Rename(path, path+".preserved"); err != nil {
				t.Fatal(err)
			}
			rejectAbsent()
			if err := os.Rename(path+".preserved", path); err != nil {
				t.Fatal(err)
			}
			cfg.AuthorityConfig.AuthorityID = "another-authority"
			if ca, err := New(cfg); err == nil {
				_ = ca.Stop()
				t.Fatal("another authority adopted the store")
			}
			cfg.AuthorityConfig.AuthorityID = ""
			reopened, err := openRoleStore(cfg.DB, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := reopened.Shutdown(); err != nil {
					t.Error(err)
				}
			}()
			if err := ensureAuthorityRole(reopened, cfg, &options{}); err != nil {
				t.Fatal(err)
			}
			after, err := reopened.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
			if err != nil || !bytes.Equal(role, after) {
				t.Fatal("refused boot changed the role")
			}
			if err := reopened.CheckIssuerRetirement(issuer.Raw, issuer.RawSubjectPublicKeyInfo, false); err == nil {
				t.Fatal("retirement was lost")
			}
			if err := reopened.CheckIssuerRetirement(issuer.Raw, issuer.RawSubjectPublicKeyInfo, true); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalStoreUnpublishedAndConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := newLocalConfig(t, driver)
			store, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
				t.Fatal("ordinary startup marked a new store")
			}
			if err := ensureUnusedLocalAuthorityStore(store); err != nil {
				t.Fatal("refusal changed application storage")
			}
			if err := store.CreateTable(authorityRoleTable); err != nil {
				t.Fatal(err)
			}
			for _, opts := range []*options{{}, {initializeLocalStore: true}} {
				if err := ensureAuthorityRole(store, cfg, opts); err == nil {
					t.Fatal("interrupted initialization was resumed")
				}
				if _, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096); !database.IsErrNotFound(err) {
					t.Fatal("unpublished marker changed")
				}
			}
			if err := store.Shutdown(); err != nil {
				t.Fatal(err)
			}
			// Preserve the interrupted target. The operator chooses a new space.
			cfg.DB.DataSource += ".new"
			start := make(chan struct{})
			results := make(chan error, 2)
			for range 2 {
				go func() {
					<-start
					s, err := openRoleStore(cfg.DB, true)
					if err == nil {
						err = ensureAuthorityRole(s, cfg, &options{initializeLocalStore: true})
						if closeErr := s.Shutdown(); closeErr != nil {
							t.Error(closeErr)
						}
					}
					results <- err
				}()
			}
			close(start)
			a, b := <-results, <-results
			if (a == nil) == (b == nil) {
				t.Fatalf("expected one bootstrap, got %v, %v", a, b)
			}
			instance, err := New(cfg, WithQuiet(true))
			if err != nil {
				t.Fatal(err)
			}
			if err := instance.Stop(); err != nil {
				t.Fatal(err)
			}
			auth, err := NewOfflineAuthority(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := auth.Shutdown(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalStoreInitializationScope(t *testing.T) {
	cfg := newLocalConfig(t, "bbolt")
	if _, err := New(cfg, WithKEMStoreInitialization(true)); err == nil {
		t.Fatal("PoP-only flag accepted on a classic store")
	}
	if _, err := New(cfg, WithKEMStoreInitialization(true), WithLocalStoreInitialization(true)); err == nil {
		t.Fatal("conflicting initialization flags accepted")
	}
	for _, driver := range []string{"postgresql", "mysql", "unavailable-driver"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "must-not-be-created")
			cfg.DB = &db.Config{Type: driver, DataSource: path}
			if instance, err := New(cfg, WithLocalStoreInitialization(true)); err == nil {
				if instance != nil {
					t.Cleanup(func() {
						if err := instance.Stop(); err != nil {
							t.Error(err)
						}
					})
				}
				t.Fatal("local initialization accepted a non-embedded or unavailable store")
			} else if !strings.Contains(err.Error(), "local initialization") {
				t.Fatalf("local initialization failed outside its scope check: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid initialization touched its data path: %v", err)
			}
		})
	}
	cfg.DB = nil
	if _, err := New(cfg, WithLocalStoreInitialization(true)); err == nil {
		t.Fatal("initialization without a persistent store was accepted")
	}
}
