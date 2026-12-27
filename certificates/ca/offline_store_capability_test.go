// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestOfflineStoreCapabilities(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			path, _ := maintenancetest.EmptyClassicV3OnDriver(t, driver)
			cfg, err := config.LoadConfiguration(path)
			if err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				if err := AuditOrderV3CompactIndexOffline(t.Context(), cfg, false, nil); err != nil {
					t.Fatal(err)
				}
				if err := AuditSLHProcessingIndexOffline(t.Context(), cfg, false, nil); err != nil {
					t.Fatal(err)
				}
				if err := ReconcileClassicExternalACMEOrder(t.Context(), cfg, "missing"); err == nil || !strings.Contains(err.Error(), "external order is not reconcilable") {
					t.Fatalf("real store did not reach external order validation: %v", err)
				}
			}
			check()
			cfg.DB.Type = strings.ToUpper(driver)
			check()
			cfg.DB.Type = driver
			if driver == "badgerv1" {
				cfg.DB.Type = "badger"
				check()
				cfg.DB.Type = driver
			}
			store, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			before, readErr := store.Get(authorityRoleTable, authorityRoleKey)
			closeErr := store.Shutdown()
			if readErr != nil || closeErr != nil {
				t.Fatalf("fixture role read/close: %v / %v", readErr, closeErr)
			}
			originalID := cfg.AuthorityConfig.AuthorityID
			cfg.AuthorityConfig.AuthorityID = "foreign-authority"
			if err := AuditOrderV3CompactIndexOffline(t.Context(), cfg, true, nil); err == nil {
				t.Fatal("foreign role accepted by compact audit")
			}
			if err := AuditSLHProcessingIndexOffline(t.Context(), cfg, true, nil); err == nil {
				t.Fatal("foreign role accepted by SLH audit")
			}
			if err := ReconcileClassicExternalACMEOrder(t.Context(), cfg, "missing"); err == nil || !strings.Contains(err.Error(), "durable authority role differs") {
				t.Fatalf("foreign role reached reconciliation: %v", err)
			}
			store, err = db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			after, readErr := store.Get(authorityRoleTable, authorityRoleKey)
			closeErr = store.Shutdown()
			if readErr != nil || closeErr != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal changed durable role or retained handle")
			}
			cfg.AuthorityConfig.AuthorityID = originalID
			check()
		})
	}
}
