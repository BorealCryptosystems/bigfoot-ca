package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestKMSX509FailureReturnsNoDER(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			manager, pq, traditional := unitKMSKeys(t, profile)
			spki, err := EnrollKMSPublicKey(manager, profile, unitPQReference, unitTraditionalReference, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := OpenKMSSigner(manager, profile, unitPQReference, unitTraditionalReference, spki, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			public, err := signer.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "KMS root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			rootDER, err := signer.CreateCertificate(rootTemplate, nil, public, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := ParseCertificate(rootDER, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := root.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "KMS leaf"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
			}
			csrTemplate := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "KMS request"}}
			crlTemplate := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
			for _, scenario := range []string{"pq failure", "traditional failure", "changed key"} {
				t.Run(scenario, func(t *testing.T) {
					original := pq.underlying
					defer func() {
						pq.underlying = original
						pq.fail = false
						traditional.fail = false
					}()
					switch scenario {
					case "pq failure":
						pq.fail = true
					case "traditional failure":
						traditional.fail = true
					case "changed key":
						spec, _ := profile.spec()
						replacement, err := mldsa.GenerateKey(spec.parameters)
						if err != nil {
							t.Fatal(err)
						}
						pq.underlying = replacement
					}
					operations := []struct {
						name string
						run  func() ([]byte, error)
					}{
						{"certificate", func() ([]byte, error) { return signer.CreateCertificate(leafTemplate, metadata, public, testDERLimits) }},
						{"certificate from issuer", func() ([]byte, error) {
							return signer.CreateCertificateFromIssuer(leafTemplate, root, public, testDERLimits)
						}},
						{"CSR", func() ([]byte, error) { return signer.CreateCertificateRequest(csrTemplate, testDERLimits) }},
						{"CRL", func() ([]byte, error) { return signer.CreateRevocationList(crlTemplate, metadata, testDERLimits) }},
						{"CRL from issuer", func() ([]byte, error) { return signer.CreateRevocationListFromIssuer(crlTemplate, root, testDERLimits) }},
					}
					for _, operation := range operations {
						t.Run(operation.name, func(t *testing.T) {
							der, err := operation.run()
							if err == nil || der != nil {
								t.Fatalf("partial DER or missing failure: %v, %d bytes", err, len(der))
							}
						})
					}
				})
			}
		})
	}
}
