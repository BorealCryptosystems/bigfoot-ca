// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	admindb "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
)

func maintenanceStoreFixture(t *testing.T, driver string) (*config.Config, string, string, []byte) {
	t.Helper()
	root := t.TempDir()
	maintenancetest.PrivateDirectory(t, root)
	cfg := &config.Config{
		DB: &authoritydb.Config{
			Type:                  driver,
			DataSource:            filepath.Join(root, "authority.db"),
			BadgerFileLoadingMode: nosql.BadgerFileIO,
		},
		AuthorityConfig: &config.AuthConfig{AuthorityID: uuid.NewString()},
		ACMEPoP: &config.ACMEPoPConfig{
			MaxActiveOrders:      4,
			MaxActivePerAccount:  2,
			MaxStoredOrderBytes:  32 << 10,
			SweepBatchSize:       1,
			SweepIntervalSeconds: 30,
		},
	}
	store, err := authoritydb.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			if err := store.Shutdown(); err != nil {
				t.Error(err)
			}
		}
	})
	for _, table := range authoritydb.AuthorityTableNames() {
		if err := store.CreateTable(table); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range admindb.TableNames() {
		if err := store.CreateTable(table); err != nil {
			t.Fatal(err)
		}
	}
	roleTable := []byte("bigfoot_authority_role_v1")
	if err := store.CreateTable(roleTable); err != nil {
		t.Fatal(err)
	}
	adapter, err := acmedb.New(store)
	if err != nil {
		t.Fatal(err)
	}
	role, err := json.Marshal(struct {
		LocalSchema string `json:"localSchema"`
		KEMSchema   string `json:"kemSchema"`
		Version     int    `json:"version"`
		Role        string `json:"role"`
		CAID        []byte `json:"caId"`
	}{
		LocalSchema: "bigfoot-local-1",
		KEMSchema:   "bigfoot-kem-1",
		Version:     3,
		Role:        "classic",
		CAID:        []byte(cfg.AuthorityConfig.AuthorityID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.InitializeEmptyAuthorityOrders(t.Context(), acmedb.OrderV3Limits{},
		roleTable, []byte("authority"), role, cfg.ACMEPoP); err != nil {
		t.Fatal(err)
	}
	if err := ca.CheckKEMStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	closed = true
	if err := store.Shutdown(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ca.json")
	writeMaintenanceConfig(t, path, cfg)
	return cfg, path, root, role
}

func writeMaintenanceConfig(t *testing.T, path string, cfg *config.Config) {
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

func TestPoPRepairConfiguredStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg, path, root, role := maintenanceStoreFixture(t, driver)
			backup, report := filepath.Join(root, "backup"), filepath.Join(root, "report.jsonl")
			args := []string{"--config", path, "--order", "missing", "--backup", backup,
				"--report", report, "--operator", "fixture-operator"}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := run(ctx, args, bytes.NewReader(nil), io.Discard); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled context diagnostic: %v", err)
			}
			if err := run(nil, args, bytes.NewReader(nil), io.Discard); err == nil {
				t.Fatal("nil context accepted")
			}
			if _, err := os.Stat(backup); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("cancelled request created backup")
			}
			originalID := cfg.AuthorityConfig.AuthorityID
			cfg.AuthorityConfig.AuthorityID = uuid.NewString()
			writeMaintenanceConfig(t, path, cfg)
			if err := run(t.Context(), args, bytes.NewReader(nil), io.Discard); err == nil || err.Error() != "KEM store schema or authority mismatch" {
				t.Fatalf("foreign authority was not refused before backup: %v", err)
			}
			if _, err := os.Stat(backup); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("foreign authority created backup")
			}
			cfg.AuthorityConfig.AuthorityID = originalID
			writeMaintenanceConfig(t, path, cfg)
			err := run(t.Context(), args, bytes.NewReader(nil), io.Discard)
			if err == nil || err.Error() != "offline PoP order is absent or invalid" {
				t.Fatalf("real configured store did not reach order diagnosis: %v", err)
			}
			if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unknown order created intervention report")
			}
			copyStore, err := nosql.OpenLocalCopy(driver, filepath.Join(backup, "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			copiedRole, readErr := copyStore.Get([]byte("bigfoot_authority_role_v1"), []byte("authority"))
			closeErr := copyStore.Close()
			if readErr != nil || closeErr != nil || !bytes.Equal(copiedRole, role) {
				t.Fatalf("verified backup lost role: %v / %v", readErr, closeErr)
			}
			store, err := authoritydb.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal("command retained database handle", err)
			}
			checkErr := ca.CheckKEMStore(store, cfg)
			closeErr = store.Shutdown()
			if checkErr != nil || closeErr != nil {
				t.Fatalf("diagnosis altered role/schema: %v / %v", checkErr, closeErr)
			}
		})
	}
}

func TestPoPRepairRejectsMissingAuthorityAndEmptyStore(t *testing.T) {
	cfg, path, root, _ := maintenanceStoreFixture(t, "bbolt")
	backup := filepath.Join(root, "backup")
	args := []string{"--config", path, "--order", "missing", "--backup", backup,
		"--report", filepath.Join(root, "report.jsonl"), "--operator", "fixture-operator"}
	original := cfg.AuthorityConfig
	cfg.AuthorityConfig = nil
	writeMaintenanceConfig(t, path, cfg)
	if err := run(t.Context(), args, bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("missing authority accepted")
	}
	cfg.AuthorityConfig = original
	cfg.DB.DataSource = filepath.Join(root, "empty.db")
	if err := os.WriteFile(cfg.DB.DataSource, nil, 0600); err != nil {
		t.Fatal(err)
	}
	writeMaintenanceConfig(t, path, cfg)
	if err := run(t.Context(), args, bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("empty store accepted")
	}
	info, err := os.Stat(cfg.DB.DataSource)
	if err != nil || info.Size() != 0 {
		t.Fatal("maintenance initialized empty store")
	}
	if _, err := os.Stat(backup); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid configuration created backup")
	}
}
