// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestValidateSignatureReplacement(t *testing.T) {
	ec := func(c elliptic.Curve) crypto.PublicKey {
		key, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key.Public()
	}
	slh := func(i int) crypto.PublicKey {
		key, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[i])
		if err != nil {
			t.Fatal(err)
		}
		return key.Public()
	}
	rsaKey := func(bits int) crypto.PublicKey {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return key.Public()
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256 := ec(elliptic.P256())
	slh0 := slh(0)
	for _, tc := range []struct {
		name          string
		before, after crypto.PublicKey
		allowed       bool
	}{
		{"missing", nil, ed, false},
		{"nil SLH", slh0, (*slhdsa.PublicKey)(nil), false},
		{"identical", ed, ed, false},
		{"family", ed, p256, false},
		{"curve", p256, ec(elliptic.P384()), false},
		{"same curve", p256, ec(elliptic.P256()), true},
		{"SLH profile", slh0, slh(1), false},
		{"same SLH", slh0, slh(0), true},
		{"same SLH key", slh0, slh0, false},
		{"RSA size", rsaKey(2048), rsaKey(3072), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSignatureReplacement(tc.before, tc.after); (err == nil) != tc.allowed {
				t.Fatalf("unexpected rekey result: %v", err)
			}
		})
	}
}
