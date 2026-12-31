// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// A local store cannot establish SQL readiness, even if it contains copied
// role and EAB marker bytes. The positive SQL case requires a real SQL driver.
func TestSQLRoleRejectsEmbeddedStoreMigrationMarker(t *testing.T) {
	cfg := &config.Config{DB: &db.Config{
		Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "role.db"),
	}}
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Shutdown() })
	cfg.AuthorityConfig = &config.AuthConfig{AuthorityID: "11111111-1111-4111-8111-111111111111"}
	if err := ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}); err != nil {
		t.Fatal(err)
	}
	cfg.AuthorityConfig = nil
	cfg.DB.Type = "postgresql"
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "authority ID is absent") {
		t.Fatalf("SQL role accepted an absent authority identity: %v", err)
	}
	cfg.AuthorityConfig = &config.AuthConfig{AuthorityID: "not-a-uuid"}
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "canonical assigned UUID") {
		t.Fatalf("SQL role accepted a malformed authority identity: %v", err)
	}
	cfg.AuthorityConfig.AuthorityID = "11111111-1111-4111-8111-111111111111"
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		t.Fatal(err)
	}
	role.Version = 3
	encoded, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set(authorityRoleTable, authorityRoleKey, encoded); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTable(emptySQLInitTable); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		authorityEABIndexComplete); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "classic SQL value capacity is unavailable") {
		t.Fatalf("embedded store and copied marker established SQL readiness: %v", err)
	}
}
