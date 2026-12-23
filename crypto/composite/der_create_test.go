package composite

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCreateCompositePKIXObjects(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range Profiles() {
		if !profile.Available() {
			if _, err := Generate(profile); err == nil {
				t.Fatal("unavailable profile accepted")
			}
			continue
		}
		t.Run(profileName(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			requestDER, err := CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "composite.example.invalid"},
				DNSNames: []string{"composite.example.invalid"},
			}, key, testDERLimits)
			if err != nil {
				t.Fatalf("create CSR: %v", err)
			}
			request, err := ParseCertificateRequest(requestDER, testDERLimits)
			if err != nil || request.VerifySignature(request.SubjectPublicKey()) != nil {
				t.Fatalf("verify CSR: %v", err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite CA"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true, IsCA: true, SubjectKeyId: []byte{1, 2, 3, 4},
			}
			certDER, err := CreateCertificate(template, nil, public, key, testDERLimits)
			if err != nil {
				t.Fatalf("create certificate: %v", err)
			}
			cert, err := ParseCertificate(certDER, testDERLimits)
			if err != nil || cert.VerifySignature(cert.SubjectPublicKey()) != nil {
				t.Fatalf("verify certificate: %v", err)
			}
			metadata, err := cert.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			crlDER, err := CreateRevocationList(&x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber: big.NewInt(7), RevocationTime: now,
				}},
			}, metadata, key, testDERLimits)
			if err != nil {
				t.Fatalf("create CRL: %v", err)
			}
			crl, err := ParseRevocationList(crlDER, testDERLimits)
			if err != nil || crl.VerifySignature(public) != nil {
				t.Fatalf("verify CRL: %v", err)
			}
			crlMetadata, err := crl.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			if len(crlMetadata.RevokedCertificateEntries) != 1 ||
				crlMetadata.RevokedCertificateEntries[0].SerialNumber.Int64() != 7 {
				t.Fatal("CRL entry changed")
			}
		})
	}
}

func TestParsedDERReturnsIndependentCopies(t *testing.T) {
	objects, _ := testCompositeObjects(t, MLDSA44Ed25519)
	spki, err := ParseSubjectPublicKeyInfo(objects[1], testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	raw := spki.RawDER()
	raw[0] ^= 1
	if !bytes.Equal(spki.RawDER(), objects[1]) {
		t.Fatal("SPKI was mutated")
	}
	certificate, err := ParseCertificate(objects[3], testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	raw = certificate.RawDER()
	raw[0] ^= 1
	tbs := certificate.TBS()
	tbs[0] ^= 1
	signature := certificate.Signature()
	signature[0] ^= 1
	metadata, err := certificate.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	metadata.Subject.CommonName = "mutated"
	again, err := certificate.Metadata()
	if err != nil || again.Subject.CommonName == "mutated" {
		t.Fatal("metadata was mutated")
	}
	if !bytes.Equal(certificate.RawDER(), objects[3]) || certificate.VerifySignature(certificate.SubjectPublicKey()) != nil {
		t.Fatal("parsed certificate was mutated")
	}
}

func TestCreateCertificateDerivesCompositeKeyIdentifier(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "auto identifier CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := CreateCertificate(template, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(der, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := parsed.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(public.Bytes())
	if !bytes.Equal(metadata.SubjectKeyId, digest[:20]) || len(template.SubjectKeyId) != 0 {
		t.Fatal("subject key identifier was not derived from the composite public key")
	}
}
