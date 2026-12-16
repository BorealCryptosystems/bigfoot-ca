// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
)

func TestSLHProofCertificateResolutionContext(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.GetSLHProofCertificateContext(ctx,
		sha256.Sum256([]byte("absent")), 1024); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolution returned %v", err)
	}
	if _, err := store.GetSLHProofCertificateContext(nil,
		sha256.Sum256([]byte("absent")), 1024); err == nil {
		t.Fatal("nil resolution context accepted")
	}
}
