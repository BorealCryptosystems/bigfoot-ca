// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// The database must be empty and isolated, and the service principal must be
// NOLOGIN before initialization. No SQL server is started by this test.
func TestClassicSQLEABMarkerOnRealPostgres(t *testing.T) {
	dsn := os.Getenv("BIGFOOT_CA_SQL_EAB_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL initializer is not configured")
	}
	databaseName := os.Getenv("BIGFOOT_CA_SQL_EAB_POSTGRES_DATABASE")
	initPrincipal := os.Getenv("BIGFOOT_CA_SQL_EAB_POSTGRES_INIT_PRINCIPAL")
	servicePrincipal := os.Getenv("BIGFOOT_CA_SQL_EAB_POSTGRES_SERVICE_PRINCIPAL")
	if databaseName == "" || initPrincipal == "" || servicePrincipal == "" {
		t.Fatal("isolated PostgreSQL principal inventory is incomplete")
	}
	const authorityID = "11111111-1111-4111-8111-111111111111"
	databaseConfig := &db.Config{
		Type:                "postgresql",
		DataSource:          dsn,
		Database:            databaseName,
		SQLOperationTimeout: "15s",
	}
	cfg := &config.Config{
		DB: databaseConfig,
		AuthorityConfig: &config.AuthConfig{
			AuthorityID: authorityID,
		},
	}
	ctx := t.Context()
	target, err := SQLAuthorityTargetDigest(ctx, databaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeEmptySQLAuthority(ctx, cfg, databaseConfig,
		initPrincipal, servicePrincipal, [32]byte{}); err == nil {
		t.Fatal("SQL initializer accepted an uninspected target")
	}
	if err := InitializeEmptySQLAuthority(ctx, cfg, databaseConfig,
		initPrincipal, servicePrincipal, target); err != nil {
		t.Fatal(err)
	}
	store, err := db.OpenForRole(databaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
		t.Fatalf("initialized SQL authority was rejected: %v", err)
	}
	encoded, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var role authorityRoleRecord
	if err := json.Unmarshal(encoded, &role); err != nil ||
		role.Version != 3 || role.Role != string(classicAuthorityRole) ||
		string(role.CAID) != authorityID {
		t.Fatalf("durable SQL authority identity differs: %v", err)
	}
	marker, err := store.GetBounded(authorityRoleTable,
		authorityEABIndexKey, len(authorityEABIndexComplete))
	if err != nil || !bytes.Equal(marker, authorityEABIndexComplete) {
		t.Fatalf("completed EAB index marker was not published: %v", err)
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		[]byte("incomplete")); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "SQL EAB account index is unavailable") {
		t.Fatalf("incomplete EAB index marker was accepted: %v", err)
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		authorityEABIndexComplete); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err != nil {
		t.Fatalf("restored SQL EAB marker was rejected: %v", err)
	}
	if err := store.Del(authorityRoleTable, authorityEABIndexKey); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "SQL EAB account index is unavailable") {
		t.Fatalf("absent EAB index marker was accepted: %v", err)
	}
	if err := store.Set(authorityRoleTable, authorityEABIndexKey,
		authorityEABIndexComplete); err != nil {
		t.Fatal(err)
	}
	cfg.AuthorityConfig.AuthorityID = ""
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "SQL classic authority ID must be") {
		t.Fatalf("absent authority UUID was accepted: %v", err)
	}
	cfg.AuthorityConfig.AuthorityID = "22222222-2222-4222-8222-222222222222"
	if err := ensureAuthorityRole(store, cfg, &options{}); err == nil ||
		!strings.Contains(err.Error(), "durable role") {
		t.Fatalf("foreign authority UUID was accepted: %v", err)
	}
}
