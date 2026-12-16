//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHMixedThreeLevelMLDSAIssuerAndCRL(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	intermediateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "mixed SLH root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	rootDER, err := CreateSLHCertificateFromIssuer(rootTemplate, nil,
		rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(12),
		Subject:               pkix.Name{CommonName: "mixed ML-DSA intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	intermediateDER, err := CreateSLHCertificateFromIssuer(intermediateTemplate,
		rootDER, intermediateKey.Public(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(13),
		Subject:      pkix.Name{CommonName: "mixed ML-DSA signed leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
		intermediate, leafPublic, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	options := ChainOptions{
		Time:            now,
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       limits,
		MaxCertificates: 4,
		MaxCRLs:         2,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	pathDER := [][]byte{intermediateDER, leafDER}
	if _, err := VerifySLHChainWithoutRevocation(rootDER, pathDER, options); err != nil {
		t.Fatalf("mixed ML-DSA three-level chain refused: %v", err)
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader,
		&x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
		}, intermediate, intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySLHChainWithLeafCRL(rootDER, pathDER, crlDER, options); err != nil {
		t.Fatalf("mixed ML-DSA CRL refused: %v", err)
	}
}
