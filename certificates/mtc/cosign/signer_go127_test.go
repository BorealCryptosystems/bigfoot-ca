// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cosign

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestSignerMLDSA44(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner("oid/1.3.6.1.4.1.32473.1", key)
	if err != nil {
		t.Fatal(err)
	}
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	root := merkle.LeafHash([]byte("entry"))
	sig, err := signer.Sign(origin, 42, 0, 1, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(signer.Public(), sig, origin, 0, 1, root); err != nil {
		t.Fatalf("valid signature: %v", err)
	}
	if err := Verify(signer.Public(), sig, origin, 0, 1, merkle.EmptyHash()); err == nil {
		t.Fatal("substituted root accepted")
	}
	if err := Verify(signer.Public(), sig, "oid/other", 0, 1, root); err == nil {
		t.Fatal("substituted log accepted")
	}
	if _, err := signer.NoteLine(sig); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner("oid/ca", nil); err == nil {
		t.Fatal("missing signer accepted")
	}
}
