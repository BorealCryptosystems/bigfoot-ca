// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func kemSubjectFixture(t *testing.T) ([]byte, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KEM test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, parsed, signer
}

func TestKEMSubjectCertificateRFC9935(t *testing.T) {
	issuerDER, issuer, signer := kemSubjectFixture(t)
	now := time.Now().UTC()
	limits := DERLimits{MaxBytes: 64 << 10, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range []mlkem.Profile{
		mlkem.MLKEM512,
		mlkem.MLKEM768,
		mlkem.MLKEM1024,
	} {
		t.Run(string(profile), func(t *testing.T) {
			privateKey, err := mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer privateKey.Destroy()
			publicKey, err := privateKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "example.test"},
				DNSNames:     []string{"example.test"},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageKeyEncipherment,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := CreateKEMSubjectCertificateFromIssuer(
				template, issuerDER, publicKey, signer, limits)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignatureFrom(issuer); err != nil {
				t.Fatal(err)
			}
			wantSPKI, err := mlkem.MarshalSPKI(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, wantSPKI) ||
				leaf.KeyUsage != x509.KeyUsageKeyEncipherment || leaf.IsCA {
				t.Fatal("certificate lost RFC 9935 subject or key usage")
			}
			badUsage := *template
			badUsage.KeyUsage = x509.KeyUsageDigitalSignature
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				&badUsage, issuerDER, publicKey, signer, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("digital signature usage accepted: %v", err)
			}
			badCA := *template
			badCA.IsCA = true
			badCA.BasicConstraintsValid = true
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				&badCA, issuerDER, publicKey, signer, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("CA subject accepted: %v", err)
			}
			badExtension := *template
			badExtension.ExtraExtensions = []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 15},
				Value: []byte{0x03, 0x02, 0x07, 0x80},
			}}
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				&badExtension, issuerDER, publicKey, signer, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("profile extension bypassed key usage: %v", err)
			}
			noUsage := *template
			noUsage.KeyUsage = 0
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				&noUsage, issuerDER, publicKey, signer, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("absent key usage accepted: %v", err)
			}
			badBasic := *template
			badBasic.ExtraExtensions = []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 19},
				Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff},
			}}
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				&badBasic, issuerDER, publicKey, signer, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("CA basic constraints extension accepted: %v", err)
			}
			_, otherSigner, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CreateKEMSubjectCertificateFromIssuer(
				template, issuerDER, publicKey, otherSigner, limits); !errors.Is(err, ErrKEMIssuance) {
				t.Fatalf("mismatched issuer key accepted: %v", err)
			}
		})
	}
}
