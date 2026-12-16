// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

func TestNewLocalAuthorityRole(t *testing.T) {
	configuration := &config.Config{
		DB: &db.Config{
			Type:       "bbolt",
			DataSource: filepath.Join(t.TempDir(), "authority.db"),
		},
	}
	store, err := db.OpenForRole(configuration.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Shutdown() })
	if err := ensureAuthorityRole(store, configuration, &options{}); err != nil {
		t.Fatal(err)
	}
	value, err := store.Get(authorityRoleTable, authorityRoleKey)
	if err != nil || !bytes.Contains(value, []byte(`"role":"classic"`)) {
		t.Fatalf("new classic role not recorded: %v", err)
	}
	if err := ensureAuthorityRole(store, configuration, &options{}); err != nil {
		t.Fatalf("same role rejected: %v", err)
	}
}

func TestUnmarkedOccupiedLocalAuthorityRefused(t *testing.T) {
	configuration := &config.Config{
		DB: &db.Config{
			Type:       "bbolt",
			DataSource: filepath.Join(t.TempDir(), "authority.db"),
		},
	}
	store, err := db.OpenForRole(configuration.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Shutdown() })
	table := db.AuthorityTableNames()[0]
	if err := store.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(table, []byte("occupied"), []byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, configuration, &options{}); err == nil ||
		!strings.Contains(err.Error(), "unmarked authority store") {
		t.Fatalf("occupied unmarked authority accepted: %v", err)
	}
	_, err = store.Get(authorityRoleTable, authorityRoleKey)
	if !database.IsErrNotFound(err) {
		t.Fatalf("refusal wrote a role record: %v", err)
	}
}
