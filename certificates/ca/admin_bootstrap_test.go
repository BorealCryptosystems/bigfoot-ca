// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
)

func adminBootstrapConfig(t *testing.T, driver, store string) *config.Config {
	t.Helper()
	cfg, err := authority.LoadConfiguration("testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = &db.Config{Type: driver, DataSource: store}
	cfg.AuthorityConfig.EnableAdmin = true
	return cfg
}

func TestLocalAdminBootstrapRestart(t *testing.T) {
	for _, driver := range []string{"badgerv1", "badgerv2", "bbolt"} {
		t.Run(driver, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.db")
			cfg := adminBootstrapConfig(t, driver, path)
			provs := cfg.AuthorityConfig.Provisioners[:2]
			cfg.AuthorityConfig.Provisioners = nil
			if err := InitializeLocalAdministration(cfg, provs, "first.example"); err != nil {
				t.Fatal(err)
			}
			if err := InitializeLocalAdministration(cfg, provs, "different.example"); err == nil {
				t.Fatal("existing store accepted a second bootstrap")
			}
			var firstID string
			for i := 0; i < 2; i++ {
				cfg := adminBootstrapConfig(t, driver, path)
				cfg.AuthorityConfig.Provisioners = nil
				service, err := New(cfg, WithQuiet(true))
				if err != nil {
					t.Fatal(err)
				}
				list, _, err := service.auth.GetAdmins("", 10)
				if err != nil || len(list) != 1 || list[0].Subject != "first.example" || list[0].Type != linkedca.Admin_SUPER_ADMIN {
					t.Fatal("initial super administrator not preserved")
				}
				p, err := service.auth.LoadProvisionerByName(provs[0].GetName())
				if err != nil || list[0].ProvisionerId != p.GetID() {
					t.Fatal("initial provisioner mismatch")
				}
				if i == 0 {
					firstID = list[0].Id
				}
				if firstID == "" || list[0].Id != firstID {
					t.Fatal("admin ID changed")
				}
				if err := service.Stop(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLocalAdminBootstrapRefusesUnmarkedStore(t *testing.T) {
	cfg := adminBootstrapConfig(t, "bbolt", filepath.Join(t.TempDir(), "ca.db"))
	provs := cfg.AuthorityConfig.Provisioners[:1]
	cfg.AuthorityConfig.Provisioners = nil
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTable([]byte("existing")); err != nil {
		t.Fatal(err)
	}
	if err := store.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if err := InitializeLocalAdministration(cfg, provs, "first.example"); err == nil {
		t.Fatal("adopted an occupied store")
	}
	store, err = db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Shutdown()
	if _, err := store.Get(authorityRoleTable, authorityRoleKey); !database.IsErrNotFound(err) {
		t.Fatal("role written on refusal")
	}
}

func TestLocalAdminBootstrapConcurrentDemotion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.db")
	cfg := adminBootstrapConfig(t, "bbolt", path)
	provs := cfg.AuthorityConfig.Provisioners[:1]
	cfg.AuthorityConfig.Provisioners = nil
	if err := InitializeLocalAdministration(cfg, provs, "first.example"); err != nil {
		t.Fatal(err)
	}
	service, err := New(cfg, WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := service.Stop(); err != nil {
			t.Error(err)
		}
	}()
	list, _, err := service.auth.GetAdmins("", 10)
	if err != nil || len(list) != 1 {
		t.Fatal("missing initial administrator")
	}
	p, err := service.auth.LoadProvisionerByName(provs[0].GetName())
	if err != nil {
		t.Fatal(err)
	}
	second := &linkedca.Admin{
		Subject:       "other.example",
		Type:          linkedca.Admin_SUPER_ADMIN,
		ProvisionerId: p.GetID(),
	}
	if err := service.auth.StoreAdmin(t.Context(), second, p); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, id := range []string{list[0].Id, second.Id} {
		go func() {
			<-start
			_, err := service.auth.UpdateAdmin(t.Context(), id, &linkedca.Admin{Type: linkedca.Admin_ADMIN})
			results <- err
		}()
	}
	close(start)
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatal("exactly one concurrent demotion must succeed")
	}
	list, _, err = service.auth.GetAdmins("", 10)
	if err != nil || len(list) != 2 {
		t.Fatal("admin list changed")
	}
	if list[0].Type == list[1].Type {
		t.Fatal("unexpected final roles")
	}
	for _, a := range list {
		if a.Type == linkedca.Admin_SUPER_ADMIN && service.auth.RemoveAdmin(t.Context(), a.Id) == nil {
			t.Fatal("last super administrator removed after concurrent demotion")
		}
	}
}
