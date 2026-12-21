// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestExternalReconcileRejectsUnsafeInputsOnRealStore(t *testing.T) {
	configPath, dbPath := maintenancetest.EmptyClassicV3(t)
	for _, args := range [][]string{
		nil,
		{"--config", configPath, "--order-id", "unknown"},
		{"--config", configPath, "--order-id", "../other", "--offline-confirmed"},
		{"--config", configPath, "--order-id", "unknown", "--offline-confirmed", "extra"},
	} {
		if err := run(context.Background(), args); err == nil {
			t.Fatalf("unsafe arguments accepted: %q", args)
		}
	}
	if err := run(context.Background(), []string{
		"--config", configPath, "--order-id", "unknown", "--offline-confirmed",
	}); err == nil {
		t.Fatal("unknown order accepted")
	}
	link := filepath.Join(t.TempDir(), "linked-ca.json")
	if err := os.Symlink(configPath, link); err == nil {
		if err := run(context.Background(), []string{
			"--config", link, "--order-id", "unknown", "--offline-confirmed",
		}); err == nil {
			t.Fatal("symbolic-link configuration accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		linkedDB := filepath.Join(t.TempDir(), "linked-authority.db")
		if err := os.Symlink(dbPath, linkedDB); err != nil {
			t.Fatal(err)
		}
		linkedConfig := filepath.Join(t.TempDir(), "linked-db-ca.json")
		raw, err := json.Marshal(&config.Config{DB: &db.Config{
			Type: "bbolt", DataSource: linkedDB,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(linkedConfig, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(context.Background(), []string{
			"--config", linkedConfig, "--order-id", "unknown", "--offline-confirmed",
		}); err == nil {
			t.Fatal("symbolic-link authority store accepted")
		}
	}
}
