// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softcas

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestKEMIssuerMatrix(t *testing.T) {
	inv := softwareIssuers(t)
	for _, names := range [][]string{inv.singles, inv.pairs} {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				// A slow preceding issuer can outlast the one-minute backdate.
				// Bind all fixtures and verifications to this issuer's own clock.
				exerciseKEMIssuer(t, name, inv.kems, time.Now().UTC().Truncate(time.Second))
			})
		}
	}
}

func TestKEMIssuerClockAfterSlowPredecessor(t *testing.T) {
	start := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	exerciseKEMIssuer(t, "Ed25519", []mlkem.Profile{mlkem.MLKEM512}, start.Add(90*time.Second))
}

func exerciseKEMIssuer(t *testing.T, name string, subjects []mlkem.Profile, now time.Time) {
	t.Helper()
	svc, der := mixedTestIssuerAt(t, name, now)
	limits := mixedTestLimits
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
			spki, err := mlkem.MarshalSPKI(pub)
			requireMixed(t, err)
			if !bytes.Equal(spki, leaf.RawSubjectPublicKeyInfo) || leaf.SerialNumber.Cmp(req.Template.SerialNumber) != 0 || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageKeyEncipherment {
				t.Fatal("unexpected KEM subject, serial or usage")
			}
			if err := composite.VerifyKEMChain([]*x509.Certificate{leaf, ca}, []*x509.Certificate{ca}, now); err != nil {
				t.Fatal(err)
			}
			if !ca.NotBefore.Equal(now.Add(-time.Minute)) || !leaf.NotBefore.Equal(now.Add(-time.Minute)) {
				t.Fatal("issuer and leaf must share the same reference time")
			}
			for _, invalid := range []time.Time{now.Add(-90 * time.Second), leaf.NotAfter.Add(time.Second)} {
				if composite.VerifyKEMChain([]*x509.Certificate{leaf, ca}, []*x509.Certificate{ca}, invalid) == nil {
					t.Fatalf("KEM certificate accepted outside validity at %s", invalid)
				}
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
