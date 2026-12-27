// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestOrdersV3IndexOnRealEmptyStore(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			configPath, _ := maintenancetest.EmptyClassicV3OnDriver(t, driver)
			for _, args := range [][]string{
				{"--config", configPath, "--offline-confirmed"},
				{"--config", configPath, "--offline-confirmed", "--repair"},
			} {
				if err := run(context.Background(), args); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestOrdersV3MaintenanceDBConfigBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "maintenance.json")
	good := []byte(`{"type":"postgresql","dataSource":"postgres://synthetic@localhost/test","database":"test"}`)
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	parsed, err := readOwnerOnlyMaintenanceDB(path)
	if err != nil || parsed.Database != "test" {
		t.Fatalf("private SQL maintenance config was rejected: %v", err)
	}
	secret := "SYNTHETIC-DO-NOT-LOG"
	bad := []byte(`{"type":"postgresql","TYPE":"postgresql","dataSource":"` + secret + `","database":"test"}`)
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOwnerOnlyMaintenanceDB(path); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("ambiguous SQL maintenance config accepted or leaked: %v", err)
	}
}

func TestOrdersV3IndexRejectsUnsafeArgumentsAndFiles(t *testing.T) {
	configPath, _ := maintenancetest.EmptyClassicV3(t)
	for _, args := range [][]string{
		nil,
		{"--config", configPath},
		{"--config", configPath, "--offline-confirmed", "extra"},
		{"--config", configPath, "--config", configPath, "--offline-confirmed"},
		{"--config", configPath, "--offline-confirmed", "--offline-confirmed"},
		{"--config", configPath, "--offline-confirmed", "--maintenance-principal", "writer"},
	} {
		if err := run(context.Background(), args); err == nil {
			t.Fatalf("unsafe arguments accepted: %q", args)
		}
	}
	link := filepath.Join(t.TempDir(), "linked-ca.json")
	if err := os.Symlink(configPath, link); err == nil {
		if err := run(context.Background(), []string{
			"--config", link, "--offline-confirmed",
		}); err == nil {
			t.Fatal("symbolic-link CA configuration accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
}
