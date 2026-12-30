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
	ctx := Bind(context.Background(), "provisioner", "account", der)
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
	if _, ok := Lookup(Bind(ctx, "", "account", der), der); ok {
		t.Fatal("missing provisioner accepted")
	}
	self, ok := Lookup(Bind(ctx, "provisioner", "", der), der)
	if !ok || self.Account != ([32]byte{}) {
		t.Fatal("certificate-key proof became an account proof")
	}
}
