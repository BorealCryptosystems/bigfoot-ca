// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestInvalidRouteHasNoClassicalZeroValue(t *testing.T) {
	route, err := ClassifyPathEvidence(nil, nil, nil, ChainOptions{})
	if route != PathRouteInvalid || !errors.Is(err, ErrPathRoute) {
		t.Fatalf("invalid route = %d, %v", route, err)
	}
	if PathRouteInvalid == PathRouteClassic {
		t.Fatal("invalid route aliases classical route")
	}
}

func TestClassifyInheritedClassicCertificates(t *testing.T) {
	paths := []string{
		"../x509util/testdata/smallstep.crt",
		"../x509util/testdata/letsencrypt.crt",
		"../x509util/testdata/google.crt",
		"../x509util/testdata/ed25519.crt",
		"../x509util/testdata/capath2/root1.crt",
		"../x509util/testdata/capath2/root2.crt",
	}
	options := ChainOptions{
		DERLimits:       DERLimits{MaxBytes: 36 << 20, MaxDepth: 32, MaxElements: 10000},
		MaxCertificates: 2,
		MaxCRLs:         1,
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			encoded, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			block, rest := pem.Decode(encoded)
			if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
				t.Fatal("invalid public certificate fixture")
			}
			route, err := ClassifyPathEvidence(block.Bytes, [][]byte{block.Bytes}, nil, options)
			if err != nil || route != PathRouteClassic {
				t.Fatalf("classic certificate route = %d, %v", route, err)
			}
		})
	}
}

func TestCompositeRouteWithoutGoX509Dependency(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite key generation requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	route, err := ClassifyPathEvidence(fixture.anchor, fixture.path, nil, fixture.options)
	if err != nil || route != PathRouteComposite {
		t.Fatalf("composite certificate route = %d, %v", route, err)
	}
}

func TestGoClientAuthAcceptsCATerminal(t *testing.T) {
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "client-auth-root.example.invalid"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "client-auth-ca.example.invalid"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate,
		root, leafPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := ca.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("Go rejected CA terminal with ClientAuth: %v", err)
	}
}

func TestSLHMetadataProjectionProbe(t *testing.T) {
	encoded, err := os.ReadFile("../slhx509/testdata/slh-dsa-sha2-128s-self.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid public SLH certificate fixture")
	}
	metadata, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.PublicKey != nil {
		t.Fatalf("Go SLH metadata precondition: unexpected %T", metadata.PublicKey)
	}
	key, err := slhdsa.ParseSPKI(metadata.RawSubjectPublicKeyInfo)
	if err != nil || key == nil {
		t.Fatalf("SLH SPKI cannot be projected: %v", err)
	}
	metadata.PublicKey = key
	if metadata.PublicKey == nil || !bytes.Equal(metadata.Raw, block.Bytes) {
		t.Fatal("metadata projection lost DER or left a nil key")
	}
	other, err := slhdsa.GenerateKey(rand.Reader, key.Profile())
	if err != nil {
		t.Fatal(err)
	}
	if key.Equal(other.Public()) {
		t.Fatal("distinct SLH keys compare equal")
	}
}
