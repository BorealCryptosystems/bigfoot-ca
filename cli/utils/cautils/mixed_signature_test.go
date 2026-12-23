// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestNativeTransportMixedSignaturesRequireAnchor(t *testing.T) {
	_, classical, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			pq, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
				NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			}
			for _, pair := range []struct {
				subject, issuer any
				mixed           bool
			}{
				{classical.Public(), pq, true}, {pq.Public(), classical, true},
				{pq.Public(), pq, false}, {classical.Public(), classical, false},
			} {
				der, err := x509.CreateCertificate(rand.Reader, template, template, pair.subject, pair.issuer)
				if err != nil {
					t.Fatal(err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				if (checkNativeTransportCertificate(cert) != nil) != pair.mixed {
					t.Fatal("unexpected native path decision")
				}
			}
		})
	}
}
