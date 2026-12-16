//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHSubjectExplicitMLDSASignature(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		parameters mldsa.Parameters
		algorithm  x509.SignatureAlgorithm
		wrong      x509.SignatureAlgorithm
	}{
		{"ML-DSA-44", mldsa.MLDSA44(), x509.MLDSA44, x509.MLDSA65},
		{"ML-DSA-65", mldsa.MLDSA65(), x509.MLDSA65, x509.MLDSA87},
		{"ML-DSA-87", mldsa.MLDSA87(), x509.MLDSA87, x509.MLDSA44},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuerKey, err := mldsa.GenerateKey(test.parameters)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			issuerTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(71),
				Subject:               pkix.Name{CommonName: "issuer"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign,
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader,
				issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{
				SerialNumber:       big.NewInt(72),
				Subject:            pkix.Name{CommonName: "leaf"},
				NotBefore:          now.Add(-time.Hour),
				NotAfter:           now.Add(time.Hour),
				KeyUsage:           x509.KeyUsageDigitalSignature,
				SignatureAlgorithm: test.algorithm,
			}
			limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
			issuedDER, err := CreateSLHSubjectCertificateFromIssuer(
				leaf, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := x509.ParseCertificate(issuedDER)
			if err != nil || issued.SignatureAlgorithm != test.algorithm {
				t.Fatalf("algorithm mismatch: %v", err)
			}
			issuer, err := x509.ParseCertificate(issuerDER)
			if err != nil || issued.CheckSignatureFrom(issuer) != nil {
				t.Fatalf("signature verification failed: %v", err)
			}
			leaf.SignatureAlgorithm = test.wrong
			if _, err := CreateSLHSubjectCertificateFromIssuer(
				leaf, issuerDER, subjectKey.PublicKey(), issuerKey, limits); err == nil {
				t.Fatal("mismatched ML-DSA algorithm accepted")
			}
		})
	}
}
