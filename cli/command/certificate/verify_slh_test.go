// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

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

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestVerifySLHCertificateCLI(t *testing.T) {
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
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, rootDER, subjectKey.PublicKey(), issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := composite.CreateSLHRevocationListFromIssuer(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}, rootDER, issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	rootPath := filepath.Join(folder, "root.crt")
	leafPath := filepath.Join(folder, "leaf.crt")
	crlPath := filepath.Join(folder, "current.crl")
	writePEM := func(path string, der []byte) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePEM(rootPath, rootDER)
	writePEM(leafPath, leafDER)
	if err := os.WriteFile(crlPath, crlDER, 0o600); err != nil {
		t.Fatal(err)
	}
	makeContext := func(roots, crl string) *cli.Context {
		t.Helper()
		set := flag.NewFlagSet("slh-verify", flag.ContinueOnError)
		set.String("roots", "", "")
		set.String("host", "", "")
		set.String("crl-file", "", "")
		set.Bool("verify-crl", false, "")
		if err := set.Parse([]string{
			"--roots=" + roots, "--host=subject.example.invalid",
			"--crl-file=" + crl, "--verify-crl", leafPath,
		}); err != nil {
			t.Fatal(err)
		}
		return cli.NewContext(cli.NewApp(), set, nil)
	}
	if err := verifyAction(makeContext(rootPath, crlPath)); err != nil {
		t.Fatalf("SLH certificate with direct CRL refused: %v", err)
	}
	revokedCRL, err := composite.CreateSLHRevocationListFromIssuer(&x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(2), RevocationTime: now.Add(-time.Second),
		}},
	}, rootDER, issuerKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, revokedCRL, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAction(makeContext(rootPath, crlPath)); err == nil {
		t.Fatal("revoked SLH certificate accepted by CLI")
	}
	if err := os.WriteFile(crlPath, crlDER, 0o600); err != nil {
		t.Fatal(err)
	}
	writePEM(rootPath, leafDER)
	if err := verifyAction(makeContext(rootPath, crlPath)); err == nil {
		t.Fatal("untrusted root accepted by CLI")
	}
}
