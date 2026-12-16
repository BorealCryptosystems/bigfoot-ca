//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSLHProofPostgreSQLIndexCannotReplaceActiveStore(t *testing.T) {
	opened, err := New(&Config{
		Type:       "bbolt",
		DataSource: filepath.Join(t.TempDir(), "certificates.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := opened.(*DB)
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	if err := store.EnableSLHProofCertificateIndex(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnablePostgreSQLSLHProofCertificateIndex(
		"invalid postgres source", ""); err == nil ||
		!strings.Contains(err.Error(), "already enabled") {
		t.Fatalf("second index activation returned %v", err)
	}
	if store.slhProofPostgreSQL != nil {
		t.Fatal("second activation replaced the local index")
	}
}
