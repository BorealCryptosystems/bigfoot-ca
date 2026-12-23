package api

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestParseCompositeHTTPSignCSR(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite HTTP CSR requires Go 1.27")
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		key, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		der, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "subject.example.invalid"},
		}, key, limits)
		if err != nil {
			t.Fatal(err)
		}
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		encoded, err := json.Marshal(map[string]any{"csr": string(csrPEM), "ott": "test-token"})
		if err != nil {
			t.Fatal(err)
		}
		var body SignRequest
		if err := json.Unmarshal(encoded, &body); err != nil {
			t.Fatal(err)
		}
		parsed, err := parseCompositeSignCSR(body.CsrPEM.Raw, profile)
		if err != nil || !bytes.Equal(parsed.RawDER(), der) {
			t.Fatalf("composite HTTP CSR lost DER: %v", err)
		}
		var rekey RekeyRequest
		if err := json.Unmarshal(encoded, &rekey); err != nil {
			t.Fatal(err)
		}
		replacement, err := parseCompositeSignCSR(rekey.CsrPEM.Raw, profile)
		if err != nil || !bytes.Equal(replacement.RawDER(), der) {
			t.Fatalf("composite HTTP rekey CSR lost DER: %v", err)
		}
		wrong := composite.MLDSA44Ed25519
		if profile == wrong {
			wrong = composite.MLDSA65P256
		}
		mixed, err := parseCompositeSignCSR(der, wrong)
		if err != nil {
			t.Fatal(err)
		}
		if verified, err := mixed.Composite(); err != nil || verified.Profile() != profile {
			t.Fatal("issuer profile replaced verified HTTP subject profile")
		}
		if _, err := parseCompositeSignCSR(der, 0); err == nil {
			t.Fatal("unknown issuer profile accepted")
		}
		encodedRequest, err := composite.ParseCertificateRequest(der, limits)
		if err != nil {
			t.Fatal(err)
		}
		signature := encodedRequest.Signature()
		index := bytes.Index(der, signature)
		if len(signature) < 2 || index < 0 || index != bytes.LastIndex(der, signature) {
			t.Fatal("composite CSR signature is not uniquely located")
		}
		for _, component := range []struct {
			name   string
			offset int
		}{
			{name: "ML-DSA", offset: 0},
			{name: "traditional", offset: len(signature) - 1},
		} {
			tampered := bytes.Clone(der)
			tampered[index+component.offset] ^= 1
			if _, err := parseCompositeSignCSR(tampered, profile); err == nil {
				t.Fatalf("tampered %s CSR signature accepted", component.name)
			}
		}
	}
	if _, err := parseCompositeSignCSR(nil, composite.MLDSA44Ed25519); err == nil {
		t.Fatal("missing composite HTTP CSR accepted")
	}
}
