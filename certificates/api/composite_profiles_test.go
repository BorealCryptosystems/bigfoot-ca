// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/asn1"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type compositeHTTPProfile struct {
	root, issuer, subject composite.Profile
}

func (p compositeHTTPProfile) policy() *provisioner.SignaturePolicy {
	if p.issuer == p.subject {
		return nil
	}
	name, _ := p.subject.Name()
	return &provisioner.SignaturePolicy{AllowedProfiles: []string{name}}
}

func compositeHTTPProfiles(t *testing.T) []compositeHTTPProfile {
	t.Helper()
	if os.Getenv("BIGFOOT_FULL_ISSUANCE") == "1" {
		return completeCompositeHTTPProfiles(t)
	}
	var result []compositeHTTPProfile
	for _, p := range []composite.Profile{composite.MLDSA44Ed25519, composite.MLDSA65P256, composite.MLDSA87P384} {
		result = append(result, compositeHTTPProfile{root: p, issuer: p, subject: p})
	}
	var available []composite.Profile
	for _, p := range composite.Profiles() {
		if p.Available() {
			available = append(available, p)
		}
	}
	for i, issuer := range available {
		root := composite.MLDSA44Ed25519
		if root == issuer {
			root = composite.MLDSA87P384
		}
		result = append(result, compositeHTTPProfile{
			root: root, issuer: issuer, subject: available[(i+1)%len(available)],
		})
	}
	return result
}

// Check the actual name and OID independently of registry order. The full
// software run must fail if any requested issuer or subject is unavailable.
func completeCompositeHTTPProfiles(t *testing.T) []compositeHTTPProfile {
	t.Helper()
	want := [...]string{
		"id-MLDSA44-RSA2048-PSS-SHA256",
		"id-MLDSA44-RSA2048-PKCS15-SHA256",
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA44-ECDSA-P256-SHA256",
		"id-MLDSA65-RSA3072-PSS-SHA512",
		"id-MLDSA65-RSA3072-PKCS15-SHA512",
		"id-MLDSA65-RSA4096-PSS-SHA512",
		"id-MLDSA65-RSA4096-PKCS15-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA65-ECDSA-P384-SHA512",
		"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
		"id-MLDSA65-Ed25519-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
		"id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
		"id-MLDSA87-Ed448-SHAKE256",
		"id-MLDSA87-RSA3072-PSS-SHA512",
		"id-MLDSA87-RSA4096-PSS-SHA512",
		"id-MLDSA87-ECDSA-P521-SHA512",
	}
	if len(want) != 18 || len(composite.Profiles()) != len(want) {
		t.Fatal("incomplete RFC 10073 inventory")
	}
	profiles := make([]composite.Profile, 0, len(want))
	for index, expected := range want {
		p, err := composite.ProfileFromOID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 37 + index})
		if err != nil {
			t.Fatal(err)
		}
		name, err := p.Name()
		if err != nil || name != expected || !p.Available() {
			t.Fatalf("missing RFC 10073 profile %s", expected)
		}
		profiles = append(profiles, p)
	}
	matrix := make([]compositeHTTPProfile, 0, len(want)*len(want))
	for _, issuer := range profiles {
		root := composite.MLDSA44Ed25519
		if root == issuer {
			root = composite.MLDSA87P384
		}
		for _, subject := range profiles {
			matrix = append(matrix, compositeHTTPProfile{root: root, issuer: issuer, subject: subject})
		}
	}
	return matrix
}
