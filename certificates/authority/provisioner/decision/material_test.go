// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestCompareSubjectKeys(t *testing.T) {
	const profile = composite.MLDSA44Ed25519
	generate := func() *composite.PublicKey {
		t.Helper()
		signer, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		defer signer.Destroy()
		pub, err := signer.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	parse := func(pub *composite.PublicKey) identity.PublicKey {
		t.Helper()
		der, err := composite.MarshalSubjectPublicKeyInfo(pub, composite.DERLimits{
			MaxBytes: 4096, MaxDepth: 8, MaxElements: 64,
		})
		if err != nil {
			t.Fatal(err)
		}
		k, err := identity.ParseSPKI(der)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	first, second := generate(), generate()
	a, b := first.Bytes(), second.Bytes()
	cut := len(a) - ed25519.PublicKeySize
	mixed, err := composite.ParsePublicKey(profile, append(a[:cut:cut], b[cut:]...))
	if err != nil {
		t.Fatal(err)
	}
	left, right, pair := parse(first), parse(second), parse(mixed)
	for _, missing := range []identity.PublicKey{{}, left.Components()[0]} {
		for _, args := range [][2]identity.PublicKey{{missing, left}, {left, missing}} {
			relation, err := CompareSubjectKeys(args[0], args[1])
			if relation != 0 || !errors.Is(err, identity.ErrPublicKey) {
				t.Fatalf("incomplete subject returned %d, %v", relation, err)
			}
		}
	}

	req, policy := validRequest()
	req.Scope.Subject = Profile{
		Algorithm: Algorithm{Name: "id-MLDSA44-Ed25519-SHA512"},
		Usage:     x509.KeyUsageDigitalSignature,
	}
	policy.Scope = req.Scope
	for _, tc := range []struct {
		name             string
		previous, target identity.PublicKey
		want             Relation
		intent           Operation
		reason           string
	}{
		{"same", left, parse(first), SameKey, Renew, ""},
		{"same is not rekey", left, left, SameKey, Rekey, "key_change_mismatch"},
		{"fresh", left, right, NewKey, Rekey, ""},
		{"same ML-DSA", left, pair, SharedComponent, Rekey, "partial_rekey"},
		{"same Ed25519", right, pair, SharedComponent, Rekey, "partial_rekey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			rel, err := CompareSubjectKeys(tc.previous, tc.target)
			if err != nil || rel != tc.want {
				t.Fatalf("relation %d, %v", rel, err)
			}
			r.Previous = previous(r, rel)
			r.Intent, r.Proof = tc.intent, HolderAndNewKey
			if tc.intent == Renew {
				r.Proof = Holder
			}
			result := Evaluate(r, policy)
			if result.Reason != tc.reason || result.Allowed() != (tc.reason == "") ||
				result.Allowed() && result.Operation != tc.intent {
				t.Fatalf("unexpected decision %+v", result)
			}
		})
	}
}

func TestStandaloneKeyRelations(t *testing.T) {
	parse := func(value any) identity.PublicKey {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(value)
		if err != nil {
			t.Fatal(err)
		}
		key, err := identity.ParseSPKI(der)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	checkAlias := func(a, b identity.PublicKey) {
		t.Helper()
		for _, operands := range [][2]identity.PublicKey{{a, b}, {b, a}} {
			if rel, err := CompareSubjectKeys(operands[0], operands[1]); err != nil || rel != SharedComponent {
				t.Fatalf("standalone alias returned %d, %v", rel, err)
			}
		}
	}
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	alternate := signer.PublicKey
	alternate.E = 3
	checkAlias(parse(&signer.PublicKey), parse(&alternate))
	// The two standard public base points have the same Montgomery
	// coordinate (RFC 7748 section 4.1). Neither is used for signing.
	pub := ed25519.PublicKey(bytes.Repeat([]byte{0x66}, ed25519.PublicKeySize))
	pub[0] = 0x58
	base := [32]byte{9}
	x, err := ecdh.X25519().NewPublicKey(base[:])
	if err != nil {
		t.Fatal(err)
	}
	checkAlias(parse(pub), parse(x))
}

func TestRSAProfileBound(t *testing.T) {
	const aligned = identity.MaxRSAModulusBits &^ 7
	for _, bits := range []uint32{aligned, aligned + 8, ^uint32(7)} {
		algorithm := Algorithm{Name: "RSA", Bits: bits}
		if algorithm.signing() != (bits == aligned) {
			t.Fatalf("incorrect RSA size decision for %d", bits)
		}
	}
}
