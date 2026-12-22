// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func newPathSLHKey(t *testing.T, set slhdsa.ParameterSet, mode slhdsa.Mode) *slhdsa.PrivateKey {
	t.Helper()
	profile, err := slhdsa.ProfileFor(set, mode)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSLHPeerPath(t *testing.T) {
	at := time.Date(2026, time.December, 22, 15, 0, 0, 0, time.UTC)
	limits := composite.DERLimits{
		MaxBytes:    composite.MaxTransportChainDERBytes,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	parse := func(der []byte, err error) *x509.Certificate {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootTemplate := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "TLS root"},
		SerialNumber:          big.NewInt(1),
		NotBefore:             at.Add(-time.Hour),
		NotAfter:              at.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootKey := newPathSLHKey(t, slhdsa.SHA2_128f, slhdsa.Pure)
	root := parse(composite.CreateSLHCertificateFromIssuer(rootTemplate, nil, rootKey.PublicKey(), rootKey, limits))
	anchors := []*x509.Certificate{root}
	leafTemplate := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "service.example.invalid"},
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"service.example.invalid"},
		NotBefore:    at.Add(-time.Minute),
		NotAfter:     at.Add(time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafKey := newPathSLHKey(t, slhdsa.SHAKE_128f, slhdsa.Pure)
	leaf := parse(composite.CreateSLHCertificateFromIssuer(leafTemplate, root.Raw, leafKey.PublicKey(), rootKey, limits))
	opts := x509.VerifyOptions{
		CurrentTime: at,
		DNSName:     leafTemplate.DNSNames[0],
	}
	originalKey := leaf.PublicKey
	serverPath := []*x509.Certificate{leaf, root}
	chains, err := VerifyServerPath(serverPath, opts, anchors)
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		t.Fatalf("server chain including root rejected: %v", err)
	}
	if serverPath[0] != leaf || leaf.PublicKey != originalKey || chains[0][0] == leaf ||
		!leafKey.PublicKey().Equal(chains[0][0].PublicKey) || !rootKey.PublicKey().Equal(chains[0][1].PublicKey) {
		t.Fatal("certificate projection changed a shared certificate or lost its key binding")
	}
	scheme, err := certificateSignatureScheme(chains[0][0], chains[0][1])
	if err != nil || scheme != 0x0912 {
		t.Fatalf("expected the issuer's SHA2-128f signature scheme, got %x, %v", uint16(scheme), err)
	}
	if _, err := certificateSignatureScheme(chains[0][0], chains[0][0]); err == nil {
		t.Fatal("accepted a SHAKE key as issuer of a SHA2 signature")
	}
	wrongDNS := opts
	wrongDNS.DNSName = "other.example.invalid"
	expired := opts
	expired.CurrentTime = at.Add(2 * time.Minute)
	client := x509.VerifyOptions{
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for name, rejected := range map[string]x509.VerifyOptions{
		"wrong DNS": wrongDNS,
		"expired":   expired,
		"wrong EKU": client,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyPeerPath([]*x509.Certificate{leaf}, rejected, anchors); err == nil {
				t.Fatal("invalid peer path accepted")
			}
		})
	}
	if _, err := VerifyServerPath(serverPath, opts, nil); err == nil {
		t.Fatal("peer-supplied root accepted as a trust anchor")
	}
	if _, err := VerifyServerPath(serverPath, opts, []*x509.Certificate{leaf}); err == nil {
		t.Fatal("unrelated trust store accepted")
	}
	badDER := bytes.Clone(leaf.Raw)
	badDER[len(badDER)-1] ^= 1
	tampered := parse(badDER, nil)
	if _, err := VerifyServerPath([]*x509.Certificate{tampered}, opts, anchors); err == nil {
		t.Fatal("altered certificate signature accepted")
	}
	hashKey := newPathSLHKey(t, slhdsa.SHA2_128f, slhdsa.Hash)
	hashLeaf := parse(composite.CreateSLHCertificateFromIssuer(leafTemplate, root.Raw, hashKey.PublicKey(), rootKey, limits))
	if _, err := VerifyServerPath([]*x509.Certificate{hashLeaf}, opts, anchors); err == nil {
		t.Fatal("HashSLH-DSA key accepted under a Pure SLH-DSA signature")
	}

	// A Pure SLH-DSA root signs an ML-DSA issuer, which signs a Pure
	// SLH-DSA client identity. Only the first two certificates go on the wire.
	issuerKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	issuerTemplate := *rootTemplate
	issuerTemplate.Subject = pkix.Name{CommonName: "TLS issuer"}
	issuerTemplate.SerialNumber = big.NewInt(3)
	issuer := parse(composite.CreateSLHCertificateFromIssuer(&issuerTemplate, root.Raw, issuerKey.Public(), rootKey, limits))
	clientTemplate := *leafTemplate
	clientTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientLeaf := parse(composite.CreateSLHSubjectCertificateFromIssuer(&clientTemplate, issuer.Raw, leafKey.PublicKey(), issuerKey, limits))
	peer := []*x509.Certificate{clientLeaf, issuer}
	mixed, err := verifyPeerPath(peer, client, anchors)
	if err != nil || len(mixed) != 1 || len(mixed[0]) != 3 {
		t.Fatalf("mixed SLH/ML client path rejected: %v", err)
	}
	if peer[0] != mixed[0][0] || peer[1] != mixed[0][1] || !leafKey.PublicKey().Equal(peer[0].PublicKey) {
		t.Fatal("peer path lost its ordering or projected key")
	}
	if got, err := certificateSignatureScheme(peer[0], peer[1]); err != nil || got != MLDSA44 {
		t.Fatalf("expected ML-DSA-44 issuer signature, got %x, %v", uint16(got), err)
	}
	if _, err := verifyPeerPath([]*x509.Certificate{clientLeaf}, client, anchors); err == nil {
		t.Fatal("unavailable issuer accepted")
	}
}

func TestSLHPathBoundsAndSignatureMapping(t *testing.T) {
	opts := x509.VerifyOptions{DNSName: "example.invalid"}
	unknown := &x509.Certificate{Raw: []byte{0x30}}
	long := make([]*x509.Certificate, composite.MaxTransportCertificates+1)
	for i := range long {
		long[i] = unknown
	}
	for _, chain := range [][]*x509.Certificate{nil, {nil}, {unknown}, long} {
		if _, err := VerifyServerPath(chain, opts, []*x509.Certificate{unknown}); err == nil {
			t.Fatal("malformed or overlong chain accepted")
		}
	}
	cert := &x509.Certificate{SignatureAlgorithm: x509.ECDSAWithSHA256}
	issuer := &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}
	if got, err := certificateSignatureScheme(cert, issuer); err != nil || got != ECDSAWithP256AndSHA256 {
		t.Fatalf("P-256 issuer mapping failed: %v", err)
	}
	issuer.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P384()}
	if _, err := certificateSignatureScheme(cert, issuer); err == nil {
		t.Fatal("P-384 issuer mapped to a P-256 scheme")
	}
	if _, err := certificateSignatureScheme(unknown, issuer); err == nil {
		t.Fatal("unknown signature accepted")
	}
}
