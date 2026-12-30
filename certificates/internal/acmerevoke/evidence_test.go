// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmerevoke

import (
	"context"
	"crypto/sha256"
	"testing"
)

func TestEvidenceBinding(t *testing.T) {
	der := []byte("public DER already verified by the ACME adapter")
	ctx := Bind(context.Background(), AccountProof, "provisioner", "account", der)
	evidence, ok := Lookup(ctx, der)
	if !ok || evidence.Account != sha256.Sum256([]byte("account")) || evidence.Provisioner != "provisioner" {
		t.Fatal("verified account binding lost")
	}
	if _, ok := Lookup(ctx, []byte("different certificate")); ok {
		t.Fatal("certificate substitution accepted")
	}
	if _, ok := Lookup(context.Background(), der); ok {
		t.Fatal("missing proof accepted")
	}
	if _, ok := Lookup(nil, der); ok {
		t.Fatal("absent context accepted")
	}
	if _, ok := Lookup(Bind(ctx, AccountProof, "", "account", der), der); ok {
		t.Fatal("missing provisioner accepted")
	}
	self, ok := Lookup(Bind(ctx, CertificateKeyProof, "provisioner", "", der), der)
	if !ok || self.Account != ([32]byte{}) {
		t.Fatal("certificate-key proof became an account proof")
	}
}

func TestEvidenceProofMode(t *testing.T) {
	der := []byte("verified public certificate")
	for _, test := range []struct {
		name    string
		proof   Proof
		account string
		valid   bool
	}{
		{"account", AccountProof, "account", true},
		{"certificate-key", CertificateKeyProof, "", true},
		{"missing-account", AccountProof, "", false},
		{"unexpected-account", CertificateKeyProof, "account", false},
		{"absent-mode", 0, "account", false},
		{"unknown-mode", 255, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			evidence, ok := Lookup(Bind(context.Background(), test.proof, "provisioner", test.account, der), der)
			if ok != test.valid {
				t.Fatalf("proof accepted = %v, want %v", ok, test.valid)
			}
			if ok && evidence.Proof != test.proof {
				t.Fatal("proof mode changed")
			}
		})
	}
}
