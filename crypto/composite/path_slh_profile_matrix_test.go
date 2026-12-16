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

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Each RFC 9909 profile must survive actual certificate and CRL signing,
// path verification and direct revocation validation. Extended CRL
// modes share this verifier and have separate scenario tests.
func TestVerifySLHPathAllProfiles(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
			if err != nil {
				t.Fatal(err)
			}
			stagingPublic, stagingSigner, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			rootTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(100),
				Subject:               pkix.Name{CommonName: "matrix root"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				SubjectKeyId:          []byte{1, 9, 8, 2},
			}
			rootStagingDER, err := x509.CreateCertificate(rand.Reader,
				rootTemplate, rootTemplate, stagingPublic, stagingSigner)
			if err != nil {
				t.Fatal(err)
			}
			rootSPKI, err := slhdsa.MarshalSPKI(rootKey.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			rootDER := signSLHTestCertificate(t, rootStagingDER, rootSPKI, rootKey)
			leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(101),
				Subject:      pkix.Name{CommonName: "matrix leaf"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			leafStagingDER, err := x509.CreateCertificate(rand.Reader,
				leafTemplate, rootTemplate, leafPublic, stagingSigner)
			if err != nil {
				t.Fatal(err)
			}
			leafDER := signSLHTestCertificate(t, leafStagingDER, nil, rootKey)
			stagingRoot, err := x509.ParseCertificate(rootStagingDER)
			if err != nil {
				t.Fatal(err)
			}
			crlStagingDER, err := x509.CreateRevocationList(rand.Reader,
				&x509.RevocationList{
					Number:     big.NewInt(1),
					ThisUpdate: now.Add(-time.Minute),
					NextUpdate: now.Add(time.Hour),
				}, stagingRoot, stagingSigner)
			if err != nil {
				t.Fatal(err)
			}
			crlDER := signSLHTestCRL(t, crlStagingDER, rootKey)
			maximum := len(rootDER)
			for _, value := range [][]byte{leafDER, crlDER} {
				if len(value) > maximum {
					maximum = len(value)
				}
			}
			options := ChainOptions{
				Time:            now,
				Purpose:         x509.ExtKeyUsageClientAuth,
				DERLimits:       DERLimits{MaxBytes: maximum, MaxDepth: 32, MaxElements: 10000},
				MaxCertificates: 3,
				MaxCRLs:         1,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			path := [][]byte{leafDER}
			if _, err := VerifySLHChainWithoutRevocation(rootDER, path, options); err != nil {
				t.Fatalf("SLH chain: %v", err)
			}
			if _, err := VerifySLHChainWithLeafCRL(rootDER, path, crlDER, options); err != nil {
				t.Fatalf("SLH leaf CRL: %v", err)
			}
			proof := []RevocationSet{{Proofs: []RevocationProof{
				DirectCRLProof{CompleteDER: crlDER},
			}}}
			if _, err := VerifySLHChainWithRevocation(rootDER, path, proof, options); err != nil {
				t.Fatalf("SLH full revocation: %v", err)
			}
		})
	}
}
