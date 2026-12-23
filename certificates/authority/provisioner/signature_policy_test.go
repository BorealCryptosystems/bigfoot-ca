// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestIndependentSignaturePolicy(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("requires Go 1.27")
	}
	compositeName, err := composite.MLDSA44Ed25519.Name()
	if err != nil {
		t.Fatal(err)
	}
	for _, issuer := range []string{"classic", "ML-DSA-87", "SLH-DSA-SHA2-128s", compositeName} {
		for _, key := range []string{"RSA", "ECDSA", "Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128s", compositeName} {
			policy := &SignaturePolicy{AllowedProfiles: []string{key}}
			for _, prov := range []Interface{&JWK{SignaturePolicy: policy}, &ACME{SignaturePolicy: policy}} {
				if !AllowsSignatureSubject(prov, issuer, key) || AllowsSignatureSubject(prov, issuer, "ML-DSA-44") || AllowsSignatureSubject(prov, "unknown", key) {
					t.Fatalf("incorrect allowlist for %q %q", issuer, key)
				}
			}
		}
	}
	for _, prov := range []Interface{&JWK{}, &ACME{}} {
		if AllowsSignatureSubject(prov, compositeName, "RSA") || AllowsSignatureSubject(prov, "classic", compositeName) || AllowsSignatureSubject(prov, "ML-DSA-65", "ML-DSA-44") || AllowsSignatureSubject(prov, "classic", "ML-KEM-768") {
			t.Fatal("implicit policy widened")
		}
	}
}

func TestSignaturePolicy(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	const issuer = composite.MLDSA65P256
	const subject = composite.MLDSA44Ed25519
	name, err := subject.Name()
	if err != nil {
		t.Fatal(err)
	}
	var defaults *SignaturePolicy
	if !defaults.Allows(issuer, issuer) || defaults.Allows(issuer, subject) || defaults.Allows(0, 0) {
		t.Fatal("invalid implicit signature policy")
	}
	policy := &SignaturePolicy{AllowedProfiles: []string{name}}
	if policy.Validate(false) != nil || policy.Validate(true) != nil ||
		!policy.Allows(issuer, subject) || policy.Allows(issuer, issuer) {
		t.Fatal("signature policy did not replace the default")
	}
	for _, p := range []Interface{&JWK{SignaturePolicy: policy}, &ACME{SignaturePolicy: policy}} {
		if !AllowsCompositeSubject(p, issuer, subject) || AllowsCompositeSubject(p, issuer, issuer) {
			t.Fatal("provisioner did not enforce the subject profile")
		}
	}
	if AllowsCompositeSubject(nil, issuer, subject) || AllowsCompositeSubject(&X5C{}, issuer, issuer) {
		t.Fatal("unavailable provisioner accepted")
	}
	for _, values := range [][]string{nil, {}, {name, name}, {name, "unknown"}, {" " + name}, make([]string, 19)} {
		p := &SignaturePolicy{AllowedProfiles: values}
		if p.Validate(true) == nil || p.Allows(issuer, subject) {
			t.Fatal("invalid signature policy accepted")
		}
	}
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		p := &SignaturePolicy{AllowedProfiles: []string{name}}
		if p.Allows(issuer, profile) != profile.Available() {
			t.Fatalf("provider availability ignored for %s", name)
		}
	}
}

func TestSLHSubjectPolicyDefaults(t *testing.T) {
	const subject = "SLH-DSA-SHA2-128f"
	const other = "HashSLH-DSA-SHA2-128f"
	for _, issuer := range []string{"classic", subject, other, "ML-DSA-44"} {
		if issuer == "ML-DSA-44" && !mldsa.Supported {
			continue
		}
		t.Run(issuer, func(t *testing.T) {
			jwk := &JWK{}
			acme := &ACME{}
			if !AllowsSignatureSubject(jwk, issuer, subject) ||
				AllowsSignatureSubject(acme, issuer, subject) != (issuer == subject) {
				t.Fatal("incorrect default authorization of SLH subject")
			}
			policy := &SignaturePolicy{AllowedProfiles: []string{subject}}
			jwk.SignaturePolicy = policy
			acme.SignaturePolicy = policy
			for _, p := range []Interface{jwk, acme} {
				if !AllowsSignatureSubject(p, issuer, subject) || AllowsSignatureSubject(p, issuer, other) {
					t.Fatal("explicit list did not replace default authorization")
				}
			}
		})
	}
}
