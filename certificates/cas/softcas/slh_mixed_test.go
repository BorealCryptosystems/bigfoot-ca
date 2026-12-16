// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSoftCASSLHSubjectUnderClassicalIssuers(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name string
		key  crypto.Signer
	}{
		{"Ed25519", edPrivate},
		{"ECDSA-P256", ecPrivate},
		{"RSA-2048", rsaPrivate},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			now := time.Now().UTC()
			issuerTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(101),
				Subject:      pkix.Name{CommonName: "classic issuer"},
				NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader,
				issuerTemplate, issuerTemplate, fixture.key.Public(), fixture.key)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(issuerDER)
			if err != nil {
				t.Fatal(err)
			}
			service, err := New(context.Background(), apiv1.Options{
				CertificateChain: []*x509.Certificate{issuer},
				Signer:           fixture.key, SLHDERLimits: limits,
			})
			if err != nil {
				t.Fatal(err)
			}
			subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateSLHCertificateRequest(
				&x509.CertificateRequest{Subject: pkix.Name{
					CommonName: "subject.example.invalid",
				}}, subjectKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := apiv1.ParseSLHRequest(csrDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			request := &apiv1.CreateSLHCertificateRequest{
				Template: &x509.Certificate{
					SerialNumber: big.NewInt(102),
					Subject:      pkix.Name{CommonName: "subject.example.invalid"},
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				},
				CSR: csr, Lifetime: time.Hour,
			}
			issued, err := service.CreateSLHCertificate(request)
			if err != nil || issued == nil || len(issued.CertificateChain) != 1 {
				t.Fatalf("mixed issuance failed: %v", err)
			}
			leaf, err := issued.Certificate.SLH()
			if err != nil {
				t.Fatal(err)
			}
			expectedSPKI, err := slhdsa.MarshalSPKI(subjectKey.PublicKey())
			if err != nil || !bytes.Equal(leaf.SubjectPublicKeyInfoDER(), expectedSPKI) {
				t.Fatal("issued subject key differs from signed CSR")
			}
			if _, err := issued.CertificateChain[0].Classic(); err != nil {
				t.Fatal("issuer chain lost classical type")
			}
			options := composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
				[][]byte{issued.Certificate.RawDER()}, options); err != nil {
				t.Fatalf("mixed certification path failed: %v", err)
			}
			_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			service.Signer = wrongKey
			if _, err := service.CreateSLHCertificate(request); err == nil {
				t.Fatal("mismatched issuer signer accepted")
			}
		})
	}
}
