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
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestCreateSLHSubjectCertificateFromClassicalIssuer(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{
		"Ed25519", "ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "RSA-2048",
	} {
		t.Run(family, func(t *testing.T) {
			var signer crypto.Signer
			switch family {
			case "Ed25519":
				_, signer, err = ed25519.GenerateKey(rand.Reader)
			case "ECDSA-P256":
				signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			case "ECDSA-P384":
				signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			case "ECDSA-P521":
				signer, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			case "RSA-2048":
				signer, err = rsa.GenerateKey(rand.Reader, 2048)
			}
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			issuerTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(41),
				Subject:               pkix.Name{CommonName: family + " issuer"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign,
				SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader,
				issuerTemplate, issuerTemplate, signer.Public(), signer)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(42),
				Subject:      pkix.Name{CommonName: "slh.example.invalid"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32,
				MaxElements: 10000}
			leafDER, err := CreateSLHSubjectCertificateFromIssuer(
				leafTemplate, issuerDER, subjectKey.PublicKey(), signer, limits)
			if err != nil {
				t.Fatalf("mixed subject issuance: %v", err)
			}
			leaf, err := x509.ParseCertificate(leafDER)
			if err != nil {
				t.Fatal(err)
			}
			wantSPKI, err := slhdsa.MarshalSPKI(subjectKey.PublicKey())
			if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, wantSPKI) ||
				!bytes.Equal(leaf.AuthorityKeyId, issuerTemplate.SubjectKeyId) {
				t.Fatal("subject SPKI or issuer AKI changed")
			}
			options := ChainOptions{
				Time: now, Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 3, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := VerifySLHChainWithoutRevocation(issuerDER,
				[][]byte{leafDER}, options); err != nil {
				t.Fatalf("mixed path rejected: %v", err)
			}
			invalidNames := *leafTemplate
			invalidNames.DNSNames = []string{"_bad.example.invalid"}
			if _, err := CreateSLHSubjectCertificateFromIssuer(
				&invalidNames, issuerDER, subjectKey.PublicKey(), signer,
				limits); err == nil {
				t.Fatal("classical issuer signed an unverifiable SLH subject name")
			}
			_, wrongSigner, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CreateSLHSubjectCertificateFromIssuer(leafTemplate,
				issuerDER, subjectKey.PublicKey(), wrongSigner, limits); err == nil {
				t.Fatal("issuer signer mismatch accepted")
			}
			short := limits
			short.MaxBytes = len(leafDER) - 1
			if _, err := CreateSLHSubjectCertificateFromIssuer(leafTemplate,
				issuerDER, subjectKey.PublicKey(), signer, short); err == nil {
				t.Fatal("DER limit bypassed")
			}
		})
	}
}

func TestCreateSLHSubjectCertificateFromMLDSAIssuer(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("ML-DSA issuer needs Go 1.27")
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, parameters := range []mldsa.Parameters{
		mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87(),
	} {
		t.Run(parameters.String(), func(t *testing.T) {
			issuerKey, err := mldsa.GenerateKey(parameters)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			issuerTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(61),
				Subject:               pkix.Name{CommonName: "ML-DSA issuer"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign,
				SubjectKeyId:          []byte{0x05, 0x06, 0x07, 0x08},
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader,
				issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(62),
				Subject:      pkix.Name{CommonName: "slh.example.invalid"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32,
				MaxElements: 10000}
			leafDER, err := CreateSLHSubjectCertificateFromIssuer(
				leafTemplate, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
			if err != nil {
				t.Fatalf("ML-DSA issuer: %v", err)
			}
			options := ChainOptions{
				Time: now, Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 3, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := VerifySLHChainWithoutRevocation(issuerDER,
				[][]byte{leafDER}, options); err != nil {
				t.Fatalf("mixed ML-DSA path rejected: %v", err)
			}
		})
	}
}
