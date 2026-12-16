// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestVerifySLHRenewedClassicalCertificate(t *testing.T) {
	issuerPublic, issuerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "issuer"},
		NotBefore:    current.Add(-time.Hour),
		NotAfter:     current.Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate,
		issuerTemplate, issuerPublic, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	subjectPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    current.Add(-time.Minute),
		NotAfter:     current.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, issuerTemplate, subjectPublic, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	value, err := casapi.ParseClassicCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(subjectPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySLHRenewedCertificate(value, issuerDER,
		spki, subjectPublic); err != nil {
		t.Fatalf("valid classical replacement refused: %v", err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSPKI, err := x509.MarshalPKIXPublicKey(otherPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySLHRenewedCertificate(value, issuerDER,
		otherSPKI, otherPublic); err == nil {
		t.Fatal("replacement with substituted SPKI accepted")
	}
	if _, err := verifySLHRenewedCertificate(value, leafDER,
		spki, subjectPublic); err == nil {
		t.Fatal("replacement with wrong issuer accepted")
	}
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	slhKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySLHRenewedCertificate(value, issuerDER,
		spki, slhKey.PublicKey()); err == nil {
		t.Fatal("classical certificate accepted for SLH replacement key")
	}
}
