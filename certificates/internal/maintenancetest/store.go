// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package maintenancetest creates isolated real stores for offline command tests.
package maintenancetest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// EmptyClassicV3 writes a valid empty v3 authority to bbolt and returns the
// owner-only configuration path. The real storage engine is used throughout.
func EmptyClassicV3(t *testing.T) (string, string) {
	t.Helper()
	return EmptyClassicV3OnDriver(t, "bbolt")
}

// EmptyClassicV3OnDriver creates the same logical fixture on a real configured
// local driver. File I/O keeps directory-store inspection portable.
func EmptyClassicV3OnDriver(t *testing.T, driver string) (string, string) {
	t.Helper()
	dbDir := t.TempDir()
	PrivateDirectory(t, dbDir)
	dbPath := filepath.Join(dbDir, "authority.db")
	dbConfig := &db.Config{
		Type:                  driver,
		DataSource:            dbPath,
		BadgerFileLoadingMode: nosql.BadgerFileIO,
	}
	store, err := db.OpenForRole(dbConfig)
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
	const roleTable = "bigfoot_authority_role_v1"
	if err := store.CreateTable([]byte(roleTable)); err != nil {
		t.Fatal(err)
	}
	acmeStore, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := acmeStore.InitializeEmptyOrdersV3(context.Background(),
		acmeNoSQL.OrderV3Limits{}, []byte(roleTable), []byte("authority"),
		[]byte(`{"localSchema":"bigfoot-local-1","version":3,"role":"classic","caId":"bWFpbnRlbmFuY2UtdGVzdA=="}`)); err != nil {
		t.Fatal(err)
	}
	closed = true
	if err := store.Shutdown(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "ca.json")
	raw, err := json.Marshal(&config.Config{
		DB:              dbConfig,
		AuthorityConfig: &config.AuthConfig{AuthorityID: "maintenance-test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	PrivateFile(t, configPath)
	return configPath, dbPath
}
