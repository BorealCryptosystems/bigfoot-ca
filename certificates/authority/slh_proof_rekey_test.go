// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestParseSLHProofV1RekeyRequest(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csr,
	}))
	valid, err := json.Marshal(map[string]string{"csr": encoded})
	if err != nil {
		t.Fatal(err)
	}
	policy := config.SLHProofPolicy{
		BodyBytes: int64(len(valid)), CSRDERBytes: int64(len(csr)),
	}
	if parsed, err := parseSLHProofV1RekeyRequest(valid, policy); err != nil ||
		len(parsed.RawDER()) != len(csr) {
		t.Fatalf("signed replacement CSR was rejected: %v", err)
	}
	badSignature := append([]byte(nil), csr...)
	badSignature[len(badSignature)-1] ^= 1
	badSignaturePEM := string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: badSignature,
	}))
	badSignatureJSON, err := json.Marshal(map[string]string{"csr": badSignaturePEM})
	if err != nil {
		t.Fatal(err)
	}
	secondPEM, err := json.Marshal(map[string]string{"csr": encoded + encoded})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		body   []byte
		policy config.SLHProofPolicy
	}{
		{"missing csr", []byte(`{}`), policy},
		{"unknown field", []byte(`{"key":"value"}`), policy},
		{"duplicate csr", []byte(`{"csr":"a","csr":"b"}`), policy},
		{"null csr", []byte(`{"csr":null}`), policy},
		{"bad signature", badSignatureJSON, policy},
		{"second PEM", secondPEM, config.SLHProofPolicy{
			BodyBytes: int64(len(secondPEM)), CSRDERBytes: int64(len(csr)),
		}},
		{"DER at limit plus one", valid, config.SLHProofPolicy{
			BodyBytes: int64(len(valid)), CSRDERBytes: int64(len(csr) - 1),
		}},
		{"body at limit plus one", valid, config.SLHProofPolicy{
			BodyBytes: int64(len(valid) - 1), CSRDERBytes: int64(len(csr)),
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseSLHProofV1RekeyRequest(test.body, test.policy); err == nil {
				t.Fatal("invalid replacement request was accepted")
			}
		})
	}
}
