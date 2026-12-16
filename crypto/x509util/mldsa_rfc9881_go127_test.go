//go:build go1.27

package x509util_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// TestRFC9881CertificateVectors checks the public certificate examples in
// RFC 9881, Appendix C.3. Their DER hashes pin the exact normative inputs.
func TestRFC9881CertificateVectors(t *testing.T) {
	cases := []struct {
		name      string
		signature x509.SignatureAlgorithm
		oid       asn1.ObjectIdentifier
		derSHA256 string
	}{
		{
			name: "mldsa44", signature: x509.MLDSA44,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
			derSHA256: "9762DDD44288AF89BDE9213F63212E273815EBBE37F2CE918C496365B1382165",
		},
		{
			name: "mldsa65", signature: x509.MLDSA65,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			derSHA256: "7BF5DA6C6EE25C59ABB6B3561C27092872FEC9052BCB98A5AA94DFA806057BD2",
		},
		{
			name: "mldsa87", signature: x509.MLDSA87,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			derSHA256: "EE6DB12F8B68B814A9FF912F6BADB8299EA9BAEBF121FCEFFA60CF23D3B97E34",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "rfc9881", tc.name+".pem"))
			if err != nil {
				t.Fatal(err)
			}
			cert, err := pemutil.ParseCertificate(data)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%X", sha256.Sum256(cert.Raw)); got != tc.derSHA256 {
				t.Fatalf("certificate DER hash = %s, want %s", got, tc.derSHA256)
			}
			if cert.SignatureAlgorithm != tc.signature || cert.PublicKeyAlgorithm != x509.MLDSA {
				t.Fatalf("certificate algorithms = %v, %v", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
			}
			checkSignedObjectAlgorithm(t, cert.Raw, tc.oid)
			checkPublicKeyAlgorithm(t, cert.RawSubjectPublicKeyInfo, tc.oid)
			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Fatalf("RFC 9881 example signature: %v", err)
			}
		})
	}
}
