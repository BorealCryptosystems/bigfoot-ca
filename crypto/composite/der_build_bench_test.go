package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func BenchmarkCompositeConstructors(b *testing.B) {
	if !mldsa.Supported {
		b.Skip("composite requires Go 1.27")
	}
	for _, item := range []struct {
		name    string
		profile Profile
	}{
		{"44Ed25519", MLDSA44Ed25519},
		{"65P256", MLDSA65P256},
		{"87P384", MLDSA87P384},
	} {
		issuer, err := Generate(item.profile)
		if err != nil {
			b.Fatal(err)
		}
		public, err := issuer.PublicKey()
		if err != nil {
			b.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		rootTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		rootDER, err := CreateCertificate(rootTemplate, nil, public, issuer, testDERLimits)
		if err != nil {
			b.Fatal(err)
		}
		root, err := ParseCertificate(rootDER, testDERLimits)
		if err != nil {
			b.Fatal(err)
		}
		csrTemplate := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}
		leafTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		crlTemplate := &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		}
		b.Run(item.name+"/CSR", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := CreateCertificateRequest(csrTemplate, issuer, testDERLimits); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(item.name+"/certificate", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := CreateCertificateFromIssuer(leafTemplate, root, public, issuer, testDERLimits); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(item.name+"/CRL", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := CreateRevocationListFromIssuer(crlTemplate, root, issuer, testDERLimits); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
