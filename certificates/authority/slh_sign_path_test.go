// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestVerifyIssuedSLHPathWithIntermediateAndCurrentRoot(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, rootDER, issuerKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "leaf.example.invalid"},
		DNSNames:     []string{"leaf.example.invalid"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, issuerDER, leafKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	rootMetadata, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	a := &Authority{rootX509Certs: []*x509.Certificate{rootMetadata}}
	parse := func(der []byte) casapi.X509Certificate {
		t.Helper()
		certificate, err := casapi.ParseSLHCertificate(der, limits)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	leaf := parse(leafDER)
	issuer := parse(issuerDER)
	root := parse(rootDER)
	if !verifyIssuedSLHPath(a, []casapi.X509Certificate{leaf, issuer}, true) {
		t.Fatal("chain without root in CAS response was rejected")
	}
	if !verifyIssuedSLHPath(a,
		[]casapi.X509Certificate{leaf, issuer, root}, true) {
		t.Fatal("chain with root in CAS response was rejected")
	}
	a.rootX509Certs = nil
	if verifyIssuedSLHPath(a, []casapi.X509Certificate{leaf, issuer}, true) {
		t.Fatal("chain without a configured root was accepted")
	}
}
