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

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHMixedThreeLevelClassicalIssuerAlgorithms(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	limits := DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	rootDER, err := CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "mixed algorithm root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		newSigner func() (crypto.Signer, error)
		algorithm x509.SignatureAlgorithm
	}{
		{
			name: "RSA-PKCS1",
			newSigner: func() (crypto.Signer, error) {
				return rsa.GenerateKey(rand.Reader, 2048)
			},
		},
		{
			name: "RSA-PSS",
			newSigner: func() (crypto.Signer, error) {
				return rsa.GenerateKey(rand.Reader, 2048)
			},
			algorithm: x509.SHA256WithRSAPSS,
		},
		{
			name: "ECDSA-P256",
			newSigner: func() (crypto.Signer, error) {
				return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			},
		},
		{
			name: "ECDSA-P384",
			newSigner: func() (crypto.Signer, error) {
				return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			},
		},
		{
			name: "ECDSA-P521",
			newSigner: func() (crypto.Signer, error) {
				return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			},
		},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			issuerKey, err := test.newSigner()
			if err != nil {
				t.Fatal(err)
			}
			issuerDER, err := CreateSLHCertificateFromIssuer(&x509.Certificate{
				SerialNumber:          big.NewInt(int64(102 + index*2)),
				Subject:               pkix.Name{CommonName: "mixed " + test.name + " issuer"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, rootDER, issuerKey.Public(), rootKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := x509.ParseCertificate(issuerDER)
			if err != nil {
				t.Fatal(err)
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber:       big.NewInt(int64(103 + index*2)),
				Subject:            pkix.Name{CommonName: "mixed " + test.name + " leaf"},
				NotBefore:          now.Add(-time.Hour),
				NotAfter:           now.Add(time.Hour),
				KeyUsage:           x509.KeyUsageDigitalSignature,
				ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				SignatureAlgorithm: test.algorithm,
			}, issuer, leafPublic, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			options := ChainOptions{
				Time:            now,
				Purpose:         x509.ExtKeyUsageClientAuth,
				DERLimits:       limits,
				MaxCertificates: 3,
				MaxCRLs:         1,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			path := [][]byte{issuerDER, leafDER}
			if _, err := VerifySLHChainWithoutRevocation(rootDER, path, options); err != nil {
				t.Fatalf("mixed certificate chain refused: %v", err)
			}
			crlDER, err := x509.CreateRevocationList(rand.Reader,
				&x509.RevocationList{
					Number:             big.NewInt(1),
					ThisUpdate:         now.Add(-time.Minute),
					NextUpdate:         now.Add(time.Hour),
					SignatureAlgorithm: test.algorithm,
				}, issuer, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifySLHChainWithLeafCRL(rootDER, path, crlDER, options); err != nil {
				t.Fatalf("mixed direct CRL refused: %v", err)
			}
			corrupted := bytes.Clone(crlDER)
			corrupted[len(corrupted)-1] ^= 1
			if _, err := VerifySLHChainWithLeafCRL(rootDER, path, corrupted, options); err == nil {
				t.Fatal("altered mixed direct CRL accepted")
			}
		})
	}
}
