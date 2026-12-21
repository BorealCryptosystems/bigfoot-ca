// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancecli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestLoadOwnerOnlyCAConfigRetainsOriginalPathAndBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	if err := os.WriteFile(path, []byte(`{"db":{"type":"bbolt","dataSource":"relative.db"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	raw, err := ReadOwnerOnlyFile(path, config.MaxConfigurationFileSize)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"db":{"type":"bbolt","dataSource":"replacement.db"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	parsed, err := config.ParseConfigurationBytes(raw, path)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Filepath() != path || parsed.DB.DataSource != "relative.db" {
		t.Fatalf("verified bytes or source path lost: %q, %q", parsed.Filepath(), parsed.DB.DataSource)
	}
	loaded, err := LoadOwnerOnlyCAConfig(path)
	if err != nil || loaded.DB.DataSource != "replacement.db" {
		t.Fatalf("current verified file was not loaded: %v", err)
	}
}

func TestReadOwnerOnlyFileRejectsUnsafePathsAndBounds(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		broad := filepath.Join(dir, "inherited.json")
		if err := os.WriteFile(broad, []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		maintenancetest.PublicFile(t, broad)
		if _, err := ReadOwnerOnlyFile(broad, 1024); err == nil {
			t.Fatal("inherited read ACL accepted")
		}
	}
	path := filepath.Join(dir, "ca.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateFile(t, path)
	if _, err := ReadOwnerOnlyFile("ca.json", 1024); err == nil {
		t.Fatal("relative path accepted")
	}
	if _, err := ReadOwnerOnlyFile(path, 1); err == nil {
		t.Fatal("oversized file accepted")
	}
	if _, err := ReadOwnerOnlyFile(dir, 1024); err == nil {
		t.Fatal("directory accepted")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadOwnerOnlyFile(path, 1024); err == nil {
			t.Fatal("group/world-readable file accepted")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err == nil {
		if _, err := ReadOwnerOnlyFile(link, 1024); err == nil {
			t.Fatal("symbolic-link leaf accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	parent := filepath.Join(t.TempDir(), "linked-dir")
	if err := os.Symlink(dir, parent); err == nil {
		if _, err := ReadOwnerOnlyFile(filepath.Join(parent, "ca.json"), 1024); err == nil {
			t.Fatal("symbolic-link parent accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
}

func TestLoadOwnerOnlyCAConfigHidesInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.json")
	secret := "SYNTHETIC-DO-NOT-LOG"
	if err := os.WriteFile(path, []byte(`{"password":"`+secret+`","db":`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOwnerOnlyCAConfig(path)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), path) {
		t.Fatalf("configuration error leaked input or path: %v", err)
	}
}

func TestPrivateOutputParentRejectsSharedAndLinkedDirectory(t *testing.T) {
	dir := t.TempDir()
	maintenancetest.PrivateDirectory(t, dir)
	path := filepath.Join(dir, "backup")
	before, err := PrivateOutputParent(path)
	if err != nil || !SamePrivateOutputParent(path, before) {
		info, statErr := os.Lstat(dir)
		t.Fatalf("private output parent rejected: %v; path=%q info=%v stat=%v", err, dir, info, statErr)
	}
	if _, err := PrivateOutputParent("backup"); err == nil {
		t.Fatal("relative output accepted")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, dir)
	} else if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := PrivateOutputParent(path); err == nil {
		t.Fatal("shared output parent accepted")
	}
	if runtime.GOOS == "windows" {
		maintenancetest.PrivateDirectory(t, dir)
	} else if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(dir, linked); err == nil {
		if _, err := PrivateOutputParent(filepath.Join(linked, "backup")); err == nil {
			t.Fatal("linked output parent accepted")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
}
