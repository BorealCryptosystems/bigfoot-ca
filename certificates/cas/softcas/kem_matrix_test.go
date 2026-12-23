// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestKEMIssuerMatrix(t *testing.T) {
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "KEM matrix CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	subjects := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, profile := range compositekem.Profiles() {
		if profile.Available() {
			subjects = append(subjects, mlkem.Profile(profile))
		}
	}
	exercise := func(t *testing.T, opts apiv1.Options, der []byte) {
		t.Helper()
		svc, err := New(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		for i, p := range subjects {
			t.Run(string(p), func(t *testing.T) {
				key, err := mlkem.Generate(p)
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				pub, err := key.PublicKey()
				if err != nil {
					t.Fatal(err)
				}
				req := &apiv1.CreateKEMCertificateRequest{Template: &x509.Certificate{
					SerialNumber: big.NewInt(int64(2 + i)), Subject: pkix.Name{CommonName: "matrix.example"},
					DNSNames: []string{"matrix.example"}, KeyUsage: x509.KeyUsageKeyEncipherment,
					NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
				}, Subject: pub, Lifetime: time.Hour, Limits: limits}
				result, err := svc.CreateKEMCertificate(req)
				if err != nil {
					t.Fatal(err)
				}
				leaf, actual, err := result.Certificate.KEM()
				if err != nil || actual.Profile() != p || len(result.CertificateChain) != 1 {
					t.Fatal("invalid KEM result")
				}
				if err := composite.VerifyKEMChain([]*x509.Certificate{leaf, ca}, []*x509.Certificate{ca}, now); err != nil {
					t.Fatal(err)
				}
				if composite.VerifyKEMChain([]*x509.Certificate{leaf, ca}, []*x509.Certificate{leaf}, now) == nil {
					t.Fatal("foreign anchor accepted")
				}
				leaf.Raw[len(leaf.Raw)-1] ^= 1
				if composite.CheckKEMIssuer(leaf, ca) == nil {
					t.Fatal("modified signature accepted")
				}
			})
		}
	}
	for _, p := range composite.Profiles() {
		if !p.Available() {
			continue
		}
		label, _ := p.Name()
		t.Run(label, func(t *testing.T) {
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			path := filepath.Join(t.TempDir(), "key.pem")
			spki, err := localkey.CreateEncrypted(path, p, password)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := localkey.OpenEncrypted(path, p, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			der, err := signer.CreateCertificate(root, nil, signer.PublicKey(), limits)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := apiv1.ParseCompositeCertificate(der, p, limits)
			if err != nil {
				t.Fatal(err)
			}
			exercise(t, apiv1.Options{CompositeCertificateChain: []apiv1.X509Certificate{issuer}, CompositeSigner: signer, CompositeDERLimits: limits}, der)
		})
	}
	for _, p := range slhdsa.Profiles() {
		t.Run(p.String(), func(t *testing.T) {
			key, err := slhdsa.GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatal(err)
			}
			der, err := composite.CreateSLHCertificateFromIssuer(root, nil, key.PublicKey(), key, limits)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := apiv1.ParseSLHCertificate(der, limits)
			if err != nil {
				t.Fatal(err)
			}
			exercise(t, apiv1.Options{SLHCertificateChain: []apiv1.X509Certificate{issuer}, SLHSigner: key, SLHDERLimits: limits}, der)
		})
	}
}
