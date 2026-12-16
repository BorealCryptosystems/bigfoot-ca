// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestCreateSLHCertificateRequest(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "slh.example.invalid"},
		DNSNames: []string{"slh.example.invalid"},
	}
	der, err := CreateSLHCertificateRequest(template, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseSLHCertificateRequest(der, limits)
	if err != nil || request.VerifySignature() != nil {
		t.Fatalf("valid SLH request rejected: %v", err)
	}
	if _, err := CreateSLHCertificateRequest(template, nil, limits); err == nil {
		t.Fatal("missing signer accepted")
	}
	tiny := limits
	tiny.MaxBytes = len(der) - 1
	if _, err := CreateSLHCertificateRequest(template, key, tiny); err == nil {
		t.Fatal("request above configured bound accepted")
	}
	der[len(der)-1] ^= 1
	if _, err := ParseSLHCertificateRequest(der, limits); err == nil {
		t.Fatal("modified request signature accepted")
	}
}

func TestSLHCSRHTTPBodySizes(t *testing.T) {
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range slhdsa.Profiles() {
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			t.Fatal(err)
		}
		der, err := CreateSLHCertificateRequest(&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "smallstep test"},
			DNSNames: []string{"test.smallstep.com"},
		}, key, limits)
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		body, err := json.Marshal(struct {
			CSR string `json:"csr"`
			OTT string `json:"ott"`
		}{string(encoded), "x"})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("profile=%s der=%d pem=%d json-min=%d", profile, len(der), len(encoded), len(body))
	}
}
