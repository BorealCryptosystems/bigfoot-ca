// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestSoftCASKEMSubject(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "KEM issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(context.Background(), apiv1.Options{
		CertificateChain: []*x509.Certificate{issuer},
		Signer:           signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 32, MaxElements: 10000}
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
			request := &apiv1.CreateKEMCertificateRequest{
				Template: &x509.Certificate{
					SerialNumber: big.NewInt(102),
					Subject:      pkix.Name{CommonName: "example.test"},
					DNSNames:     []string{"example.test"},
					KeyUsage:     x509.KeyUsageKeyEncipherment,
				},
				Subject:  publicKey,
				Lifetime: time.Hour,
				Limits:   limits,
			}
			response, err := service.CreateKEMCertificate(request)
			if err != nil {
				t.Fatal(err)
			}
			leaf, key, err := response.Certificate.KEM()
			if err != nil || key.Profile() != profile {
				t.Fatalf("typed ML-KEM certificate: %v", err)
			}
			spki, err := mlkem.MarshalSPKI(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) ||
				leaf.CheckSignatureFrom(issuer) != nil ||
				len(response.CertificateChain) != 1 {
				t.Fatal("signed ML-KEM leaf or issuer chain differs")
			}
			if _, err := apiv1.ParseKEMCertificate(
				response.Certificate.RawDER(), mlkem.MLKEM512, limits,
			); profile != mlkem.MLKEM512 && err == nil {
				t.Fatal("wrong ML-KEM profile accepted")
			}
			badUsage := *request
			badTemplate := *request.Template
			badTemplate.KeyUsage = x509.KeyUsageDigitalSignature
			badUsage.Template = &badTemplate
			if _, err := service.CreateKEMCertificate(&badUsage); err == nil {
				t.Fatal("signature key usage accepted")
			}
		})
	}
}
