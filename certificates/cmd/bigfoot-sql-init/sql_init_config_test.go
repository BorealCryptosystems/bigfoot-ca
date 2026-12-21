// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestReadInitDBConfigRequiresPrivateBoundFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "init.json")
	valid := []byte(`{"type":"postgresql","dataSource":"synthetic","database":"synthetic"}`)
	if err := os.WriteFile(path, valid, 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	if cfg, err := readInitDBConfig(path); err != nil || cfg.Database != "synthetic" {
		t.Fatalf("private initialization config rejected: %v", err)
	}
	if _, err := readInitDBConfig("init.json"); err == nil {
		t.Fatal("relative initialization config accepted")
	}
	if _, err := readInitDBConfig(dir); err == nil {
		t.Fatal("directory accepted as initialization config")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, path)
	} else if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readInitDBConfig(path); err == nil {
		t.Fatal("shared initialization config accepted")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PrivateFile(t, path)
	} else if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err == nil {
		if _, err := readInitDBConfig(link); err == nil {
			t.Fatal("linked initialization config accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	parentLink := filepath.Join(t.TempDir(), "linked-dir")
	if err := os.Symlink(dir, parentLink); err == nil {
		if _, err := readInitDBConfig(filepath.Join(parentLink, "init.json")); err == nil {
			t.Fatal("linked initialization parent accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"type":"postgresql","database":"a","database":"b","dataSource":"synthetic"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readInitDBConfig(path); err == nil || strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("ambiguous initialization config accepted or leaked: %v", err)
	}
}
