package skae

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"

	"github.com/smallstep/go-attestation/attest"
)

// This API is unavailable. Keep its actual refusal covered instead of a
// permanently skipped example expecting an unimplemented extension.
func TestCreateSubjectKeyAttestationEvidenceExtensionUnavailable(t *testing.T) {
	akCert := &x509.Certificate{
		Issuer:                pkix.Name{CommonName: "AK Test Issuer"},
		SerialNumber:          big.NewInt(1337),
		OCSPServer:            []string{"https://www.example.com/ocsp/1"},
		IssuingCertificateURL: []string{"https://www.example.com/issuing/cert1"},
	}
	for _, encrypted := range []bool{false, true} {
		extension, err := CreateSubjectKeyAttestationEvidenceExtension(akCert, attest.CertificationParameters{}, encrypted)
		if err == nil || err.Error() != "not implemented yet" || len(extension.Id) != 0 || extension.Critical || len(extension.Value) != 0 {
			t.Fatal("unimplemented SKAE operation must not return an extension")
		}
	}
}
