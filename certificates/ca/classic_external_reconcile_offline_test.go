// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func TestExternalReconcileLocalStorePathGuard(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "authority.db")
	store, err := db.OpenForRole(&db.Config{Type: "bbolt", DataSource: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Shutdown(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DB: &db.Config{Type: "bbolt", DataSource: dbPath}}
	if err := ReconcileClassicExternalACMEOrder(context.Background(), cfg,
		"unknown"); err == nil || strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("real regular store did not pass path guard: %v", err)
	}
	before, err := checkLocalSLHIndexStorePath(dbPath)
	if err != nil || !sameLocalAuthorityPath(dbPath, before) {
		t.Fatalf("real store path identity was lost: %v", err)
	}
	if err := os.Rename(dbPath, dbPath+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if sameLocalAuthorityPath(dbPath, before) {
		t.Fatal("substituted datastore retained old identity")
	}
	cfg.DB.DataSource = "relative.db"
	if err := ReconcileClassicExternalACMEOrder(context.Background(), cfg,
		"unknown"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative datastore path accepted: %v", err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "linked.db")
		if err := os.Symlink(dbPath+".old", link); err != nil {
			t.Fatal(err)
		}
		cfg.DB.DataSource = link
		if err := ReconcileClassicExternalACMEOrder(context.Background(), cfg,
			"unknown"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("symbolic-link datastore accepted: %v", err)
		}
	}
}
