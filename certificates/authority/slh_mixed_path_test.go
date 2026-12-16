// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestVerifyIssuedSLHPathUnderClassicalIssuerPurposes(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	issuerPublic, issuerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "classic issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, issuerPublic, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	issuerValue, err := casapi.ParseClassicCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{rootX509Certs: []*x509.Certificate{issuer}}
	for index, fixture := range []struct {
		name    string
		usages  []x509.ExtKeyUsage
		unknown []asn1.ObjectIdentifier
		want    bool
	}{
		{"client auth", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, true},
		{"code signing", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, nil, true},
		{"no EKU", nil, nil, true},
		{"unsupported EKU", nil, []asn1.ObjectIdentifier{{1, 2, 3, 4}}, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			leafDER, err := composite.CreateSLHSubjectCertificateFromIssuer(
				&x509.Certificate{
					SerialNumber: big.NewInt(int64(index + 2)),
					Subject:      pkix.Name{CommonName: "subject.example.invalid"},
					NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
					KeyUsage:           x509.KeyUsageDigitalSignature,
					ExtKeyUsage:        fixture.usages,
					UnknownExtKeyUsage: fixture.unknown,
				}, issuerDER, subjectKey.PublicKey(), issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := casapi.ParseSLHCertificate(leafDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			got := verifyIssuedSLHPath(a,
				[]casapi.X509Certificate{leaf, issuerValue}, false)
			if got != fixture.want {
				t.Fatalf("path accepted=%v, want %v", got, fixture.want)
			}
		})
	}
}
