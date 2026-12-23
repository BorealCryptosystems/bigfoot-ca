// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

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
	if policy.Validate(false) == nil || policy.Validate(true) != nil ||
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
