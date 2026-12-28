// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreInstallPartBoundaries(t *testing.T) {
	root := t.TempDir()
	staging, target := filepath.Join(root, "staging"), filepath.Join(root, "target")
	must(t, makeSite(staging))
	must(t, makeSite(target))
	err := installPart(staging, target, dataDir)
	if !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), "restore source inspection") || strings.Contains(err.Error(), root) {
		t.Fatalf("missing source diagnostic: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(target, dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing source created a target")
	}
	// The single-file auxiliary store retains its existing installation format.
	ancillaryFixture(t, staging, Bolt)
	must(t, installPart(staging, target, backupAux))
	verifyAncillaryValue(t, target, Bolt)
	if _, err := os.Lstat(filepath.Join(staging, backupAux)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("installed auxiliary source remains")
	}
	before, err := os.ReadFile(filepath.Join(target, backupAux))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(staging, backupAux), []byte("must not replace the existing store"), 0600))
	// A second installation is refused and leaves existing bytes intact.
	if err := installPart(staging, target, backupAux); err != ErrConflict {
		t.Fatal("existing target accepted", err)
	}
	after, err := os.ReadFile(filepath.Join(target, backupAux))
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("existing auxiliary store replaced")
	}
}
