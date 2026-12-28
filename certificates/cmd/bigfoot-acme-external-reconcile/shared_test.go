// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	admindb "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Requires empty, dedicated databases and initially disabled service identities.
// Database provisioning and destruction belong to the isolated test harness.
func TestExternalReconcileSharedStores(t *testing.T) {
	if os.Getenv("BIGFOOT_EXTERNAL_RECONCILE_DISPOSABLE_SQL") != "1" {
		t.Skip("dedicated external reconciliation databases are not configured")
	}
	for _, backend := range []struct{ driver, prefix string }{
		{"postgresql", "BIGFOOT_EXTERNAL_TEST_POSTGRES_"},
		{"mysql", "BIGFOOT_EXTERNAL_TEST_MYSQL_"},
	} {
		t.Run(backend.driver, func(t *testing.T) {
			read := func(name string) string {
				value := os.Getenv(backend.prefix + name)
				if value == "" {
					t.Fatalf("missing isolated fixture setting %s", name)
				}
				return value
			}
			initializer := &db.Config{
				Type: backend.driver, DataSource: read("INIT_DSN"), Database: read("DATABASE"),
			}
			runtimeConfig := *initializer
			runtimeConfig.DataSource = read("RUNTIME_DSN")
			cfg := &config.Config{
				DB:              &runtimeConfig,
				AuthorityConfig: &config.AuthConfig{AuthorityID: uuid.NewString()},
			}
			initPrincipal, servicePrincipal := read("INIT_PRINCIPAL"), read("SERVICE_PRINCIPAL")
			target, err := ca.SQLAuthorityTargetDigest(t.Context(), initializer)
			if err != nil {
				t.Fatalf("inspect isolated initialization target: %T", err)
			}
			if err := ca.InitializeEmptySQLAuthority(t.Context(), cfg, initializer,
				initPrincipal, servicePrincipal, target); err != nil {
				t.Fatalf("initialize isolated authority: %T", err)
			}
			if err := testutil.GrantFixtureServiceData(t.Context(), backend.driver,
				initializer.DataSource, initializer.Database, servicePrincipal); err != nil {
				t.Fatalf("grant fixture data access: %T", err)
			}
			if err := testutil.SetFixtureServiceLogin(t.Context(), backend.driver,
				initializer.DataSource, servicePrincipal, true); err != nil {
				t.Fatalf("activate fixture service: %T", err)
			}
			root := t.TempDir()
			maintenancetest.PrivateDirectory(t, root)
			path := filepath.Join(root, "ca.json")
			writeExternalFixtureConfig(t, path, cfg)
			result := prepareExternalResult(t, cfg)
			backupExternalFixture(t, cfg, filepath.Join(root, "before.json"))
			args := []string{"--config", path, "--order-id", result.OrderID, "--offline-confirmed"}
			identity := cfg.AuthorityConfig.AuthorityID
			cfg.AuthorityConfig.AuthorityID = uuid.NewString()
			writeExternalFixtureConfig(t, path, cfg)
			if err := runExternalFixtureCommand(t, args); err == nil {
				t.Fatal("foreign authority reconciled an order")
			}
			cfg.AuthorityConfig.AuthorityID = identity
			writeExternalFixtureConfig(t, path, cfg)
			if err := runExternalFixtureCommand(t, []string{"--config", path,
				"--order-id", "unknown", "--offline-confirmed"}); err == nil {
				t.Fatal("unknown order was reconciled")
			}
			if err := runExternalFixtureCommand(t, args); err != nil {
				t.Fatal(err)
			}
			id := verifyExternalPublication(t, cfg, result)
			if err := runExternalFixtureCommand(t, args); err != nil {
				t.Fatal(err)
			}
			if verifyExternalPublication(t, cfg, result) != id {
				t.Fatal("repeated publication changed the certificate identity")
			}
		})
	}
}

func writeExternalFixtureConfig(t *testing.T, path string, cfg *config.Config) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
}

// Save this small, idle fixture through nosql before confirming the offline
// precondition. This is test data preservation, not a general backup utility
// or a claim that production restoration has been qualified.
func backupExternalFixture(t *testing.T, cfg *config.Config, path string) {
	t.Helper()
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatalf("open fixture for preservation: %T", err)
	}
	defer func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	tables := append(db.AuthorityTableNames(), acmedb.TableNames()...)
	tables = append(tables, admindb.TableNames()...)
	tables = append(tables, []byte("bigfoot_authority_role_v1"), []byte("bigfoot_authority_init_v1"))
	rows := make(map[string][]*database.Entry)
	for _, table := range tables {
		entries, err := store.List(table)
		if err != nil {
			t.Fatalf("read fixture table %s: %T", table, err)
		}
		if len(entries) > 128 {
			t.Fatal("fixture contains unexpected records")
		}
		rows[string(table)] = entries
	}
	raw, err := json.Marshal(rows)
	if err != nil || len(raw) > 1<<20 {
		t.Fatal("fixture preservation exceeds its expected bound", err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, raw) {
		t.Fatal("fixture preservation differs from the source", err)
	}
}
