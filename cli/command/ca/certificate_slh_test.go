// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestValidateSLHSignResponse(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	now := time.Now()
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SLH root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuerKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "subject.example.invalid"},
		DNSNames:  []string{"subject.example.invalid"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, rootDER, subjectKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("slh-response", flag.ContinueOnError)
	set.String("ca-root", "", "")
	utils.ExpectedEKUFlag().Apply(set)
	if err := set.Parse([]string{"--ca-root=" + rootPath}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	response := &api.SignResponse{
		ServerPEM: api.Certificate{Certificate: leaf},
		CaPEM:     api.Certificate{Certificate: root},
		CertChainPEM: []api.Certificate{
			{Certificate: leaf}, {Certificate: root},
		},
	}
	if err := validateSLHSignResponse(ctx, subjectKey.PublicKey(), response); err == nil {
		t.Fatal("accepted a client-only certificate without a client context")
	}
	if err := ctx.Set("expected-eku", "clientAuth"); err != nil {
		t.Fatal(err)
	}
	if err := validateSLHSignResponse(ctx, subjectKey.PublicKey(), response); err != nil {
		t.Fatalf("valid response refused: %v", err)
	}
	otherKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSLHSignResponse(ctx, otherKey.PublicKey(), response); err == nil {
		t.Fatal("response with another subject key accepted")
	}
	wrong := *response
	wrong.ServerPEM = api.Certificate{Certificate: root}
	if err := validateSLHSignResponse(ctx, subjectKey.PublicKey(), &wrong); err == nil {
		t.Fatal("inconsistent response fields accepted")
	}
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: leafDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateSLHSignResponse(ctx, subjectKey.PublicKey(), response); err == nil {
		t.Fatal("untrusted root accepted")
	}
}
