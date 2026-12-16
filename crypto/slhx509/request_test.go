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

func testRequestDER(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/slh-dsa-sha2-128s-request.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public CSR fixture")
	}
	return block.Bytes
}

func TestParseAndVerifyRequest(t *testing.T) {
	der := testRequestDER(t)
	request, err := ParseRequest(der, len(der))
	if err != nil {
		t.Fatal(err)
	}
	if got := request.PublicKey().Profile().String(); got != "SLH-DSA-SHA2-128s" {
		t.Fatalf("profile = %q", got)
	}
	if err := request.VerifySignature(); err != nil {
		t.Fatalf("proof of possession: %v", err)
	}
	metadata, err := request.Metadata()
	if err != nil || metadata.Subject.CommonName != "bigfoot-s02.example.invalid" {
		t.Fatalf("metadata: %v, %v", metadata, err)
	}
}

func TestRefuseAlteredRequestSignatureAndBounds(t *testing.T) {
	der := testRequestDER(t)
	altered := bytes.Clone(der)
	altered[len(altered)-1] ^= 1
	request, err := ParseRequest(altered, len(altered))
	if err != nil {
		t.Fatalf("altered signature should remain parseable: %v", err)
	}
	if err := request.VerifySignature(); !errors.Is(err, ErrRequest) {
		t.Fatalf("altered signature accepted: %v", err)
	}
	if _, err := ParseRequest(der, len(der)-1); !errors.Is(err, ErrRequest) {
		t.Fatalf("oversized request accepted: %v", err)
	}
	if _, err := ParseRequest(append(der, 0), len(der)+1); !errors.Is(err, ErrRequest) {
		t.Fatalf("trailing request bytes accepted: %v", err)
	}
}
