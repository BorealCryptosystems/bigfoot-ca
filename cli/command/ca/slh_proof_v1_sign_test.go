// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHProofV1SignCSRChecksSignatureAndLimits(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	csr, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "subject.example.invalid"},
		DNSNames: []string{"subject.example.invalid"},
	}, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "request.csr")
	write := func(der []byte) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE REQUEST", Bytes: der,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(csr)
	parsedDER, metadata, err := slhProofV1SignCSR(path,
		96<<10, 768<<10, 1<<20)
	if err != nil || len(parsedDER) != len(csr) ||
		metadata.Subject.CommonName != "subject.example.invalid" {
		t.Fatalf("signed SLH CSR refused: %v", err)
	}
	if _, _, err := slhProofV1SignCSR(path,
		int64(len(csr)-1), 768<<10, 1<<20); err == nil {
		t.Fatal("oversized DER CSR accepted")
	}
	bad := append([]byte(nil), csr...)
	bad[len(bad)-1] ^= 1
	write(bad)
	if _, _, err := slhProofV1SignCSR(path,
		96<<10, 768<<10, 1<<20); err == nil {
		t.Fatal("tampered SLH CSR accepted")
	}
}

func TestSLHProofV1ReadChainFileRejectsTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.crt")
	encoded := append(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00},
	}), []byte("trailing data")...)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := slhProofV1ReadChainFile(path, 1024); err == nil {
		t.Fatal("trailing data after the X5C chain was accepted")
	}
}
