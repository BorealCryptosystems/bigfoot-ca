// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// This exercises the role guard against a real bbolt store. SQL driver
// behavior is reserved for the separate database qualification campaign.
func TestSQLRoleRequiresCompletedEABMigrationMarker(t *testing.T) {
	cfg := &config.Config{DB: &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "role.db"),
	}}
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Shutdown() })
	if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
		t.Fatal(err)
	}
	cfg.DB.Type = "postgresql"
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
		t.Fatal("SQL authority started without an EAB migration marker")
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		[]byte("incomplete")); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
		t.Fatal("SQL authority accepted an incomplete EAB migration")
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		authorityEABIndexComplete); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
		t.Fatalf("completed migration marker was rejected: %v", err)
	}
}
