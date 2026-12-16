// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestParseSLHProofV1SignApplication(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "example.invalid"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csr,
	}))
	good, err := json.Marshal(map[string]any{
		"csr": encoded, "subject": "example.invalid",
		"sans": []string{"example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := (&config.Config{}).EffectiveSLHProofPolicy()
	application, request, claims, err := parseSLHProofV1SignApplication(good, policy)
	if err != nil || application.Subject != "example.invalid" ||
		len(request.RawDER()) == 0 || claims["subject"] != "example.invalid" {
		t.Fatalf("valid signed application rejected: %v", err)
	}
	for _, test := range []struct {
		name string
		raw  []byte
	}{
		{"missing CSR", []byte(`{"subject":"example.invalid"}`)},
		{"missing subject", []byte(`{"csr":"unused"}`)},
		{"unknown field", append(good[:len(good)-1], []byte(`,"unknown":true}`)...)},
		{"trailing JSON", append(append([]byte{}, good...), []byte(`{}`)...)},
		{"empty SAN", []byte(`{"csr":"unused","subject":"example.invalid","sans":[""]}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, _, err := parseSLHProofV1SignApplication(test.raw, policy); err == nil {
				t.Fatal("invalid signed application accepted")
			}
		})
	}
	policy.ApplicationBytes = 1
	if _, _, _, err := parseSLHProofV1SignApplication(good, policy); err == nil {
		t.Fatal("application byte limit was not enforced")
	}
}

func TestProjectClassicSLHProofChainRejectsEmpty(t *testing.T) {
	if _, err := projectClassicSLHProofChain(nil); err == nil {
		t.Fatal("empty issuer response was accepted")
	}
}
