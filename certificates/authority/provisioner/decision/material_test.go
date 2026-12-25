// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/ed25519"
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
