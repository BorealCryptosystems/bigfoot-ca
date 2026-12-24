// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"testing"
)

func TestX509Decision(t *testing.T) {
	p := &JWK{SignaturePolicy: &SignaturePolicy{AllowedProfiles: []string{"Ed25519"}, AllowedOperations: []string{"issue"}}}
	r := X509RequestDecision{
		Provisioner: p, Issuer: "classic", Subject: "Ed25519", Operation: IssueX509, Proof: SignedRequest,
		Active: true, ProviderReady: true, EngineReady: true, StorageReady: true,
	}
	if reason := ResolveX509(r); reason != "" {
		t.Fatal(reason)
	}
	// Change only the configuration, keeping the same verified request.
	p.SignaturePolicy.AllowedProfiles = []string{"ECDSA"}
	if reason := ResolveX509(r); reason != "signature_profile_denied" {
		t.Fatal(reason)
	}
	p.SignaturePolicy.AllowedProfiles = []string{"Ed25519"}
	for _, tc := range []struct {
		reason string
		change func(*X509RequestDecision)
	}{
		{"holder_proof_required", func(d *X509RequestDecision) { d.Provisioner = &JWK{}; d.Operation = RenewX509 }},
		{"operation_denied", func(d *X509RequestDecision) { d.Operation = RenewX509 }},
		{"operation_denied", func(d *X509RequestDecision) { d.Operation = RekeyX509 }},
		{"operation_denied", func(d *X509RequestDecision) { d.Operation = RevokeX509; d.Proof = AuthorizedRevocation }},
		{"inactive_provisioner", func(d *X509RequestDecision) { d.Active = false }},
		{"issuer_unavailable", func(d *X509RequestDecision) { d.ProviderReady = false }},
		{"storage_unavailable", func(d *X509RequestDecision) { d.StorageReady = false }},
		{"engine_unavailable", func(d *X509RequestDecision) { d.EngineReady = false }},
		{"revocation_only", func(d *X509RequestDecision) { d.RevocationOnly = true }},
		{"issuance_proof_required", func(d *X509RequestDecision) { d.Proof = AuthorizedOrder }},
		{"kem_proof_or_profile_denied", func(d *X509RequestDecision) { d.Proof = KEMPossession }},
	} {
		candidate := r
		tc.change(&candidate)
		if reason := ResolveX509(candidate); reason != tc.reason {
			t.Errorf("got %q, want %s", reason, tc.reason)
		}
	}
	for _, adapter := range []Interface{&X5C{}, &OIDC{}, &K8sSA{}, &AWS{}, &Azure{}, &GCP{}, &Nebula{}} {
		if AdapterRestriction(adapter, "ML-DSA-44", IssueX509) != "" || AdapterRestriction(adapter, "id-MLDSA44-Ed25519-SHA512", IssueX509) == "" {
			t.Fatalf("native and envelope proof paths confused for %T", adapter)
		}
	}
}

func TestSignatureRestrictions(t *testing.T) {
	const good = `{"allowedProfiles":["RSA","ECDSA"],"allowedRSABits":[3072],"allowedECDSACurves":["P-256"],"allowedKeyUsages":["digitalSignature"],"allowedExtendedKeyUsages":["clientAuth"]}`
	var policy SignaturePolicy
	if err := json.Unmarshal([]byte(good), &policy); err != nil {
		t.Fatal(err)
	}
	if err := policy.Validate(false); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []string{
		`{"allowedOperations":[]}`, `{"allowedOperations":null}`, `{"allowedOperations":["issue","issue"]}`,
		`{"allowedOperations":["reissue"]}`, `{"AllowedOperations":["issue"]}`,
		`{"allowedProfiles":["RSA"],"allowedProfiles":["ECDSA"]}`, `{"allowedRSABits":[1024]}`,
		`{"allowedECDSACurves":["bogus"]}`, `{"allowedKeyUsages":["certSign"]}`,
		`{"allowedExtendedKeyUsages":["any"]}`, `{"allowedExtendedKeyUsages":["serverAuth","serverAuth"]}`,
	} {
		var other SignaturePolicy
		if err := json.Unmarshal([]byte(good), &other); err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal([]byte(edit), &other) == nil && other.Validate(false) == nil {
			t.Errorf("accepted %s", edit)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{PublicKey: key.Public(), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if err := policy.CheckTemplate(&cert); err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*x509.Certificate){
		func(c *x509.Certificate) { c.PublicKey = small.Public() },
		func(c *x509.Certificate) { c.PublicKey = other.Public() },
		func(c *x509.Certificate) { c.ExtKeyUsage = nil },
		func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 37}, Value: []byte{0}}}
		},
	} {
		candidate := cert
		mutate(&candidate)
		if policy.CheckTemplate(&candidate) == nil {
			t.Fatal("accepted unauthorized template")
		}
	}
}
