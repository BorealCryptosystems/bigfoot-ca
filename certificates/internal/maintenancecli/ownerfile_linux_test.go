//go:build linux

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancecli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadOwnerOnlyFileRejectsForeignUID(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("foreign UID fixture requires root")
	}
	path := filepath.Join(t.TempDir(), "foreign.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Skipf("foreign UID fixture unavailable: %v", err)
	}
	if _, err := ReadOwnerOnlyFile(path, 1024); err == nil {
		t.Fatal("foreign-owned configuration accepted")
	}
}
