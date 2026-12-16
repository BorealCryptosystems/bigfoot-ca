package composite

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestRFC10073CertificateDER(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	contents, err := os.ReadFile("testdata/rfc10073-certificate-public.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Tests []struct {
			X5C string `json:"x5c"`
			PK  string `json:"pk"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(contents, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Tests) != 1 {
		t.Fatal("unexpected public vector count")
	}
	der, err := base64.StdEncoding.DecodeString(fixture.Tests[0].X5C)
	if err != nil {
		t.Fatal(err)
	}
	public, err := base64.StdEncoding.DecodeString(fixture.Tests[0].PK)
	if err != nil {
		t.Fatal(err)
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	certificate, err := ParseCertificate(der, limits)
	if err != nil {
		validation := validateDER(der, limits)
		signed, envelopeErr := parseSignedDER(der, limits)
		var fieldsErr error
		var metadataErr error
		if signed != nil {
			_, _, fieldsErr = certificateFields(signed.TBS(), limits)
			_, metadataErr = x509.ParseCertificate(der)
		}
		t.Fatalf("parse=%v validation=%v envelope=%v fields=%v metadata=%v", err, validation, envelopeErr, fieldsErr, metadataErr)
	}
	if certificate.Profile() != MLDSA44Ed25519 || !bytes.Equal(certificate.RawDER(), der) {
		t.Fatal("RFC certificate profile or DER changed")
	}
	if !bytes.Equal(certificate.SubjectPublicKey().Bytes(), public) {
		t.Fatal("RFC certificate key mismatch")
	}
	if err := certificate.VerifySignature(certificate.SubjectPublicKey()); err != nil {
		t.Fatalf("RFC certificate signature: %v", err)
	}
}
