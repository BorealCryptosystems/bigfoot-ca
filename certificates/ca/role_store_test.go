// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql/database"
)

func TestConfiguredMTCAuthorityRoleWire(t *testing.T) {
	cfg := staticMTCRoleConfig()
	cfg.MTC.CAID = []byte{1}
	cfg.MTC.LogNumber = 1
	record, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"role":"mtc"`)) {
		t.Fatalf("unexpected durable MTC role: %s", encoded)
	}
}

func TestMTCLeaseIdentityStableAcrossRoleMigration(t *testing.T) {
	cfg := staticMTCRoleConfig()
	cfg.MTC.CAID = []byte{1}
	cfg.MTC.LogNumber = 1
	role, err := configuredAuthorityRole(cfg, &options{})
	if err != nil {
		t.Fatal(err)
	}
	newLease, err := mtcSQLLeaseIdentity(role)
	if err != nil {
		t.Fatal(err)
	}
	role.Version = 1
	oldLease, err := json.Marshal(role)
	if err != nil || !bytes.Equal(newLease, oldLease) {
		t.Fatalf("MTC SQL lease identity changed with schema version: %v", err)
	}
}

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
	if err != nil || !bytes.Contains(value, []byte(`"role":"classic"`)) ||
		!bytes.Contains(value, []byte(`"version":2`)) {
		t.Fatalf("new classic role not recorded: %v", err)
	}
	marker, err := store.Get([]byte("acme_account_order_meta_v1"),
		[]byte("complete"))
	if err != nil || string(marker) != "v1" {
		t.Fatalf("new authority has no account order marker: %q, %v", marker, err)
	}
	if err := ensureAuthorityRole(store, configuration, &options{}); err != nil {
		t.Fatalf("same role rejected: %v", err)
	}
	mtc := staticMTCRoleConfig()
	mtc.DB = configuration.DB
	mtc.MTC.CAID = []byte{1}
	mtc.MTC.LogNumber = 1
	if err := ensureAuthorityRole(store, mtc, &options{}); err == nil ||
		!strings.Contains(err.Error(), "durable role") {
		t.Fatalf("role inversion accepted: %v", err)
	}
	unchanged, err := store.Get(authorityRoleTable, authorityRoleKey)
	if err != nil || !bytes.Equal(unchanged, value) {
		t.Fatalf("role inversion changed durable record: %v", err)
	}
}

func TestLegacyRoleRefusesNewRuntimeForBothRoles(t *testing.T) {
	for _, role := range []string{"classic", "mtc"} {
		t.Run(role, func(t *testing.T) {
			var cfg *config.Config
			if role == "mtc" {
				cfg = staticMTCRoleConfig()
				cfg.MTC.CAID = []byte{1}
				cfg.MTC.LogNumber = 1
			} else {
				cfg = &config.Config{}
			}
			cfg.DB = &db.Config{Type: "bbolt",
				DataSource: filepath.Join(t.TempDir(), "authority.db")}
			store, err := db.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Shutdown() })
			want, err := configuredAuthorityRole(cfg, &options{})
			if err != nil {
				t.Fatal(err)
			}
			want.Version = 1
			legacy, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.CreateTable(authorityRoleTable); err != nil {
				t.Fatal(err)
			}
			if err := store.Set(authorityRoleTable, authorityRoleKey, legacy); err != nil {
				t.Fatal(err)
			}
			if err := ensureAuthorityRole(store, cfg, &options{}); err == nil {
				t.Fatal("unmigrated role was accepted by runtime")
			}
		})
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
