//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestSignedCertificateNearGoTransportLimit(t *testing.T) {
	limits := DERLimits{MaxBytes: MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	rootKey, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := rootKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "transport root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, err := leafKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "transport leaf"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	base, err := CreateCertificateFromIssuer(template, root, leafPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	targetLeafBytes := GoTLSCertificateMessageBytes - 1 - 3 - 2*(3+2) - len(rootDER)
	valueBytes := targetLeafBytes - len(base) - 64
	if valueBytes <= 0 {
		t.Fatal("unexpectedly large base certificate")
	}
	issue := func(size int) []byte {
		t.Helper()
		copyTemplate := *template
		copyTemplate.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
			Value: bytes.Repeat([]byte{1}, size),
		}}
		der, err := CreateCertificateFromIssuer(&copyTemplate, root, leafPublic, rootKey, limits)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	near := issue(valueBytes)
	if gap := targetLeafBytes - len(near); gap < 0 || gap > 128 {
		t.Fatalf("signed certificate missed transport boundary by %d bytes", gap)
	}
	if err := CheckTransportChain([][]byte{near, rootDER}); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(near, limits)
	if err != nil || parsed.VerifySignature(rootPublic) != nil {
		t.Fatalf("near-boundary certificate signature is invalid: %v", err)
	}
	if _, err := x509.ParseCertificate(near); err != nil {
		t.Fatalf("near-boundary certificate is not readable by Go X.509: %v", err)
	}
	over := issue(valueBytes + 256)
	if err := CheckTransportChain([][]byte{over, rootDER}); err == nil {
		t.Fatal("signed certificate beyond Go TLS transport boundary accepted")
	}
}
