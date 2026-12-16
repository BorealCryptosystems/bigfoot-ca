// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"testing"
)

func TestSLHPathAdapterAcrossToolchains(t *testing.T) {
	data, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public certificate fixture")
	}
	limits := DERLimits{MaxBytes: len(block.Bytes), MaxDepth: 32, MaxElements: 10000}
	certificate, err := parseSLHPathCertificate(block.Bytes, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifySignature(certificate.PublicKey()); err != nil {
		t.Fatalf("SLH signature: %v", err)
	}
	limits.MaxBytes--
	if _, err := parseSLHPathCertificate(block.Bytes, limits); !errors.Is(err, ErrChain) {
		t.Fatalf("oversized certificate accepted: %v", err)
	}
	limits.MaxBytes += 2
	if _, err := parseSLHPathCertificate(append(bytes.Clone(block.Bytes), 0), limits); !errors.Is(err, ErrChain) {
		t.Fatalf("trailing DER accepted: %v", err)
	}
}
