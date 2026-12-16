// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteKEMCertificateExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leaf.crt")
	old := []byte("existing certificate must remain intact")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeKEMCertificateExclusive(path,
		[]*x509.Certificate{{Raw: []byte{1, 2, 3}}}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing certificate was not refused exclusively: %v", err)
	}
	stored, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, old) {
		t.Fatalf("existing certificate was modified: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeKEMCertificateExclusive(path,
		[]*x509.Certificate{{Raw: []byte{1, 2, 3}}}); err != nil {
		t.Fatal(err)
	}
	stored, err = os.ReadFile(path)
	if err != nil || !bytes.Contains(stored, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("new certificate was not encoded: %v", err)
	}
}
