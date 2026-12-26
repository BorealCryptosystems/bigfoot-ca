// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func cosignerPublic(t *testing.T, parameters mldsa.Parameters) *mldsa.PublicKey {
	t.Helper()
	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	return key.Public().(*mldsa.PublicKey)
}

func TestCosignerIdentities(t *testing.T) {
	ca := cosignerPublic(t, mldsa.MLDSA44())
	mirror := cosignerPublic(t, mldsa.MLDSA44())
	left, right, err := CosignerIdentities(ca, mirror)
	if err != nil || left.Equal(right) {
		t.Fatalf("independent keys: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(ca)
	if err != nil {
		t.Fatal(err)
	}
	independent, err := identity.ParseSPKI(der)
	if err != nil || !independent.Equal(left) {
		t.Fatalf("SPKI identity differs: %v", err)
	}
	reopened, err := mldsa.NewPublicKey(mldsa.MLDSA44(), ca.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := CosignerIdentities(reopened, mirror)
	if err != nil || !again.Equal(left) {
		t.Fatalf("redecoded key differs: %v", err)
	}
	copy := left.Canonical()
	copy[0] ^= 1
	if bytes.Equal(left.Canonical(), copy) {
		t.Fatal("identity exposes mutable storage")
	}
	for _, tc := range []struct {
		name       string
		ca, mirror *mldsa.PublicKey
	}{
		{"missing CA", nil, mirror},
		{"missing mirror", ca, nil},
		{"zero CA", &mldsa.PublicKey{}, mirror},
		{"zero mirror", ca, &mldsa.PublicKey{}},
		{"same key", ca, ca},
		{"same material new object", ca, reopened},
		{"CA parameters", cosignerPublic(t, mldsa.MLDSA65()), mirror},
		{"mirror parameters", ca, cosignerPublic(t, mldsa.MLDSA87())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, err := CosignerIdentities(tc.ca, tc.mirror)
			if !errors.Is(err, ErrCertificate) || len(a.Canonical()) != 0 || len(b.Canonical()) != 0 {
				t.Fatalf("invalid pair returned identities: %v", err)
			}
		})
	}
}

func TestCosignerCompositeComponentIdentity(t *testing.T) {
	key, err := composite.Generate(composite.MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := public.Bytes()
	component, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw[:mldsa.MLDSA44PublicKeySize])
	if err != nil {
		t.Fatal(err)
	}
	other := cosignerPublic(t, mldsa.MLDSA44())
	for _, mirrorRole := range []bool{false, true} {
		caKey, mirrorKey := component, other
		if mirrorRole {
			caKey, mirrorKey = other, component
		}
		ca, mirror, err := CosignerIdentities(caKey, mirrorKey)
		if err != nil {
			t.Fatal(err)
		}
		der, err := composite.MarshalSubjectPublicKeyInfo(public, composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 16, MaxElements: 1024,
		})
		if err != nil {
			t.Fatal(err)
		}
		pair, err := identity.ParseSPKI(der)
		if err != nil {
			t.Fatal(err)
		}
		for _, role := range []struct {
			key  identity.PublicKey
			want bool
		}{{ca, !mirrorRole}, {mirror, mirrorRole}} {
			forward, first := pair.SharesMaterial(role.key)
			reverse, second := role.key.SharesMaterial(pair)
			if first != nil || second != nil || forward != role.want || reverse != role.want {
				t.Fatalf("component separation: %v/%v, %v/%v", forward, reverse, first, second)
			}
		}
	}
}

func TestTrustZeroCosignerRefusal(t *testing.T) {
	_, trust, _, _ := testSignedStandalone(t)
	if err := trust.Validate(); err != nil {
		t.Fatal(err)
	}
	trust.CAPublic = &mldsa.PublicKey{}
	if err := trust.Validate(); !errors.Is(err, ErrCertificate) {
		t.Fatalf("zero CA: %v", err)
	}
	if err := trust.validateBase(); !errors.Is(err, ErrCertificate) {
		t.Fatalf("zero CA in topology-independent validation: %v", err)
	}
	_, trust, _, _ = testSignedStandalone(t)
	trust.MirrorPublic = &mldsa.PublicKey{}
	if err := trust.Validate(); !errors.Is(err, ErrCertificate) {
		t.Fatalf("zero mirror: %v", err)
	}
}
