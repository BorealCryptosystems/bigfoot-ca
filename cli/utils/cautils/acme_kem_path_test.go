// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSameKEMPathRejectsExistingAlias(t *testing.T) {
	dir := t.TempDir()
	password := filepath.Join(dir, "password")
	if err := os.WriteFile(password, []byte("test-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !sameKEMPath(password, filepath.Join(dir, ".", "password")) {
		t.Fatal("same path was not detected")
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Link(password, alias); err == nil &&
		!sameKEMPath(password, alias) {
		t.Fatal("hardlink alias was not detected")
	}
	if sameKEMPath(password, filepath.Join(dir, "different")) {
		t.Fatal("different path was rejected")
	}
}
