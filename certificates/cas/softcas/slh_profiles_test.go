// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSoftCASSLHAllProfiles(t *testing.T) {
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH issuer"},
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, issuerKey.PublicKey(), issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := apiv1.ParseSLHCertificate(rootDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			service, err := New(context.Background(), apiv1.Options{
				SLHCertificateChain: []apiv1.X509Certificate{root},
				SLHSigner:           issuerKey, SLHDERLimits: limits,
			})
			if err != nil {
				t.Fatal(err)
			}
			subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "subject.example.invalid"},
			}, subjectKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := apiv1.ParseSLHRequest(csrDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := service.CreateSLHCertificate(&apiv1.CreateSLHCertificateRequest{
				Template: &x509.Certificate{
					SerialNumber: big.NewInt(2),
					Subject:      pkix.Name{CommonName: "subject.example.invalid"},
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				},
				CSR: csr, Lifetime: time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
			options := composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
				[][]byte{issued.Certificate.RawDER()}, options); err != nil {
				t.Fatalf("issued path: %v", err)
			}
			crl, err := service.CreateSLHCRL(&apiv1.CreateCRLRequest{
				RevocationList: &x509.RevocationList{
					Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute),
					NextUpdate: now.Add(time.Hour),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := composite.VerifySLHChainWithLeafCRL(rootDER,
				[][]byte{issued.Certificate.RawDER()}, crl.CRL, options); err != nil {
				t.Fatalf("issued path with CRL: %v", err)
			}
		})
	}
}
