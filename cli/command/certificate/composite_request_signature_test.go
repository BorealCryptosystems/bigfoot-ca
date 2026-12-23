package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestClassicalCSRWithRFC10073SignatureIsRefused(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "classical"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &outer)
	if err != nil || len(rest) != 0 {
		t.Fatalf("parse fixture: %v", err)
	}
	outer.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}
	raw, err = asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		t.Fatalf("standard parser rejected fixture before dispatch: %v", err)
	}
	if !hasRFC10073RequestSignature(csr.Raw) {
		t.Fatal("RFC 10073 CSR signature was not classified")
	}
	for _, format := range []string{"text", "json", "pem"} {
		var output bytes.Buffer
		handled, err := inspectCompositeRequest(&output, csr, format, false, 208<<20)
		if !handled || !errors.Is(err, composite.ErrProfile) {
			t.Fatalf("format %s selected classical inspection: handled=%v err=%v", format, handled, err)
		}
	}
	path := filepath.Join(t.TempDir(), "request.pem")
	encoded := append([]byte{0xef, 0xbb, 0xbf},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCertificateInputWithSLHLimit(path, 8, 1<<20); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized CSR was not selected and bounded: %v", err)
	}
}
