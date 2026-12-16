// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package slhx509

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"testing"
)

func testCertificateDER(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public fixture")
	}
	return block.Bytes
}

func TestParseAndVerifySelfSignedCertificate(t *testing.T) {
	der := testCertificateDER(t)
	parsed, err := ParseCertificate(der, len(der))
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.SignatureProfile().String(); got != "SLH-DSA-SHA2-128s" {
		t.Fatalf("signature profile = %q", got)
	}
	if got := parsed.PublicKey().Profile().String(); got != "SLH-DSA-SHA2-128s" {
		t.Fatalf("subject profile = %q", got)
	}
	if err := parsed.VerifySignature(parsed.PublicKey()); err != nil {
		t.Fatalf("self signature: %v", err)
	}
	metadata, err := parsed.Metadata()
	if err != nil || metadata.Subject.CommonName != "bigfoot-s02.example.invalid" {
		t.Fatalf("metadata: %v, %v", metadata, err)
	}
}

func TestRefuseAlteredSignatureAndTrailingDER(t *testing.T) {
	der := testCertificateDER(t)
	altered := bytes.Clone(der)
	altered[len(altered)-1] ^= 1
	parsed, err := ParseCertificate(altered, len(altered))
	if err != nil {
		t.Fatalf("altered signature should remain parseable: %v", err)
	}
	if err := parsed.VerifySignature(parsed.PublicKey()); !errors.Is(err, ErrCertificate) {
		t.Fatalf("altered signature accepted: %v", err)
	}
	if _, err := ParseCertificate(append(der, 0), len(der)+1); !errors.Is(err, ErrCertificate) {
		t.Fatalf("trailing DER accepted: %v", err)
	}
	if _, err := ParseCertificate(der, len(der)-1); !errors.Is(err, ErrCertificate) {
		t.Fatalf("oversized DER accepted: %v", err)
	}
	if _, err := ParseCertificate(der, 0); !errors.Is(err, ErrCertificate) {
		t.Fatalf("unbounded DER accepted: %v", err)
	}
}
