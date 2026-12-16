// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHSubjectExplicitClassicalSignatureMatchesGoX509(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSmall, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		signer    crypto.Signer
		algorithm x509.SignatureAlgorithm
	}{
		{"RSA-SHA256", rsaKey, x509.SHA256WithRSA},
		{"RSA-1024-default", rsaSmall, x509.UnknownSignatureAlgorithm},
		{"RSA-SHA384", rsaKey, x509.SHA384WithRSA},
		{"RSA-SHA512", rsaKey, x509.SHA512WithRSA},
		{"RSA-PSS-SHA256", rsaKey, x509.SHA256WithRSAPSS},
		{"RSA-PSS-SHA384", rsaKey, x509.SHA384WithRSAPSS},
		{"RSA-PSS-SHA512", rsaKey, x509.SHA512WithRSAPSS},
		{"ECDSA-SHA256", ecdsaKey, x509.ECDSAWithSHA256},
		{"ECDSA-SHA384", ecdsaKey, x509.ECDSAWithSHA384},
		{"ECDSA-SHA512", ecdsaKey, x509.ECDSAWithSHA512},
		{"Ed25519", edKey, x509.PureEd25519},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			issuerTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "issuer"},
				NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				BasicConstraintsValid: true, IsCA: true,
				KeyUsage: x509.KeyUsageCertSign,
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader,
				issuerTemplate, issuerTemplate, test.signer.Public(), test.signer)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(issuerDER)
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "leaf"},
				NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				SignatureAlgorithm: test.algorithm,
			}
			referenceDER, err := x509.CreateCertificate(rand.Reader,
				leaf, issuer, test.signer.Public(), test.signer)
			if err != nil {
				t.Fatal(err)
			}
			limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
			issuedDER, err := CreateSLHSubjectCertificateFromIssuer(
				leaf, issuerDER, subject.PublicKey(), test.signer, limits)
			if err != nil {
				t.Fatalf("SLH subject issuance failed: %v", err)
			}
			var reference, issued struct {
				TBS       asn1.RawValue
				Algorithm pkix.AlgorithmIdentifier
				Signature asn1.BitString
			}
			if _, err := asn1.Unmarshal(referenceDER, &reference); err != nil {
				t.Fatal(err)
			}
			if _, err := asn1.Unmarshal(issuedDER, &issued); err != nil {
				t.Fatal(err)
			}
			referenceAlgorithm, err := asn1.Marshal(reference.Algorithm)
			if err != nil {
				t.Fatal(err)
			}
			issuedAlgorithm, err := asn1.Marshal(issued.Algorithm)
			if err != nil || !bytes.Equal(issuedAlgorithm, referenceAlgorithm) {
				t.Fatalf("signature AlgorithmIdentifier differs from Go X.509: %v", err)
			}
			parsed, err := x509.ParseCertificate(issuedDER)
			if err != nil || parsed.CheckSignatureFrom(issuer) != nil {
				t.Fatalf("issued SLH subject signature invalid: %v", err)
			}
		})
	}
	if _, _, err := slhSubjectIssuerAlgorithm(rsaKey.Public(), x509.ECDSAWithSHA256); err == nil {
		t.Fatal("RSA signer accepted ECDSA signature algorithm")
	}
	if _, _, err := slhSubjectIssuerAlgorithm(rsaKey.Public(), x509.MD5WithRSA); err == nil {
		t.Fatal("MD5 signature algorithm accepted")
	}
	if _, _, err := slhSubjectIssuerAlgorithm(rsaKey.Public(), x509.SHA1WithRSA); err == nil {
		t.Fatal("RSA SHA-1 certificate signature accepted")
	}
	if _, _, err := slhSubjectIssuerAlgorithm(ecdsaKey.Public(), x509.ECDSAWithSHA1); err == nil {
		t.Fatal("ECDSA SHA-1 certificate signature accepted")
	}
}
