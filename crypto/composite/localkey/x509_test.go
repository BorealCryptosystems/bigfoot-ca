package localkey

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestLocalKeySignsX509ObjectsAllProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	limits := composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 24, MaxElements: 256}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		t.Run(profileName(profile), func(t *testing.T) {
			password := testPassword(t)
			path := filepath.Join(t.TempDir(), "issuer.pem")
			spki, err := CreateEncrypted(path, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := OpenEncrypted(path, profile, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "composite root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			rootDER, err := signer.CreateCertificate(rootTemplate, nil, signer.PublicKey(), limits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := composite.ParseCertificate(rootDER, limits)
			if err != nil || root.VerifySignature(signer.PublicKey()) != nil {
				t.Fatalf("root parse or signature: %v", err)
			}
			csrTemplate := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "request"}}
			csrDER, err := signer.CreateCertificateRequest(csrTemplate, limits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := composite.ParseCertificateRequest(csrDER, limits)
			if err != nil || csr.VerifySignature(signer.PublicKey()) != nil {
				t.Fatalf("CSR parse or signature: %v", err)
			}
			crlTemplate := &x509.RevocationList{
				Number:     big.NewInt(1),
				ThisUpdate: now,
				NextUpdate: now.Add(time.Hour),
			}
			crlDER, err := signer.CreateRevocationListFromIssuer(crlTemplate, root, limits)
			if err != nil {
				t.Fatal(err)
			}
			crl, err := composite.ParseRevocationList(crlDER, limits)
			if err != nil || crl.VerifySignature(signer.PublicKey()) != nil {
				t.Fatalf("CRL parse or signature: %v", err)
			}
		})
	}
}
