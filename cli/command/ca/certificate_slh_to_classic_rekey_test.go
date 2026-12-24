// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/urfave/cli"
)

// Check denial of a change from SLH and preserve the positive checks on
// generated replacement keys by applying them to same-profile subjects.
func testSLHReplacementCLI(t *testing.T, keyType, curve string,
	keySize int, caURL, serviceRootPath, issuerPath, passwordPath,
	oldCertPath, oldKeyPath, authorityID, provisionerID string,
	password []byte, issuerDER []byte, changingProfile bool,
) {
	t.Helper()
	folder := t.TempDir()
	newCertPath := filepath.Join(folder, "rekeyed.crt")
	newKeyPath := filepath.Join(folder, "rekeyed.key")
	set := flag.NewFlagSet("slh-to-classical-rekey", flag.ContinueOnError)
	set.Var(new(cli.StringSlice), "expected-eku", "")
	set.String("password-file", "", "")
	set.String("ca-url", "", "")
	set.String("root", "", "")
	set.String("ca-root", "", "")
	set.String("authority-id", "", "")
	set.String("provisioner-id", "", "")
	set.String("out-cert", "", "")
	set.String("out-key", "", "")
	set.String("kty", "", "")
	set.String("curve", "", "")
	set.Int("size", 0, "")
	set.Bool("force", false, "")
	args := []string{
		"--password-file=" + passwordPath,
		"--ca-url=" + caURL,
		"--root=" + serviceRootPath,
		"--ca-root=" + issuerPath,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + provisionerID,
		"--out-cert=" + newCertPath,
		"--out-key=" + newKeyPath,
		"--kty=" + keyType,
		"--force",
	}
	if curve != "" {
		args = append(args, "--curve="+curve)
	}
	if keySize != 0 {
		args = append(args, "--size="+fmt.Sprint(keySize))
	}
	args = append(args, oldCertPath, oldKeyPath)
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	context := cli.NewContext(cli.NewApp(), set, nil)
	if changingProfile {
		err := rekeyCertificateAction(context)
		if err == nil || !strings.Contains(err.Error(), "profile must match the existing subject") {
			t.Fatalf("SLH to %s did not fail on a profile mismatch: %v", keyType, err)
		}
		for _, path := range []string{newCertPath, newKeyPath} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("cross-profile refusal wrote an output")
			}
		}
		return
	}
	if err := rekeyCertificateAction(context); err != nil {
		t.Fatalf("CLI same-profile %s rekey: %v", keyType, err)
	}
	encodedCert, err := os.ReadFile(newCertPath)
	if err != nil {
		t.Fatal(err)
	}
	certBlock, _ := pem.Decode(encodedCert)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		t.Fatal("CLI wrote no replacement certificate")
	}
	issued, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || issued.PublicKey == nil {
		t.Fatalf("CLI replacement certificate is not classical: %v", err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{
		MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
	}
	if _, err := composite.ParseSLHCertificate(issuerDER, limits); err == nil {
		if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
			[][]byte{issued.Raw}, composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageClientAuth,
				DERLimits: limits, MaxCertificates: 2, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}); err != nil {
			t.Fatalf("CLI SLH-issued replacement path: %v", err)
		}
	} else {
		roots := x509.NewCertPool()
		roots.AddCert(issuer)
		if _, err := issued.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: time.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Fatalf("CLI replacement path: %v", err)
		}
	}
	encodedKey, err := os.ReadFile(newKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, rest := pem.Decode(encodedKey)
	if keyBlock == nil ||
		keyBlock.Type != "ENCRYPTED PRIVATE KEY" &&
			!x509.IsEncryptedPEMBlock(keyBlock) ||
		len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("CLI replacement key is not one encrypted PEM file")
	}
	parsed, err := pemutil.Parse(encodedKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		t.Fatal("CLI replacement key is not a signer")
	}
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(spki, issued.RawSubjectPublicKeyInfo) {
		t.Fatalf("CLI replacement key does not match certificate: %v", err)
	}
	response := &api.SignResponse{
		ServerPEM: api.NewCertificate(issued),
		CaPEM:     api.NewCertificate(issuer),
		CertChainPEM: []api.Certificate{
			api.NewCertificate(issued), api.NewCertificate(issuer),
		},
	}
	if err := validateSLHResponseSPKI(context, []byte{1}, response); err == nil {
		t.Fatal("CLI accepted replacement certificate with wrong SPKI")
	}
	response.CaPEM = api.NewCertificate(issued)
	response.CertChainPEM[1] = api.NewCertificate(issued)
	if err := validateSLHResponseSPKI(context, spki, response); err == nil {
		t.Fatal("CLI accepted replacement certificate with wrong issuer path")
	}
}

func testSLHProfileChangeRefusals(t *testing.T, endpoint, clientTLSRootPath, issuerPath, passwordPath,
	renewedPath, keyPath, authorityID, adminProvisionerID string, password, issuerDER []byte) {
	t.Helper()
	for _, subject := range []struct {
		name  string
		curve string
		size  int
	}{
		{name: "OKP"},
		{name: "EC", curve: "P-256"},
		{name: "RSA", size: 2048},
	} {
		t.Run("deny-slh-profile-change-"+subject.name, func(t *testing.T) {
			testSLHReplacementCLI(t, subject.name,
				subject.curve, subject.size, endpoint,
				clientTLSRootPath, issuerPath, passwordPath,
				renewedPath, keyPath, authorityID,
				adminProvisionerID, password, issuerDER, true)
		})
	}
	if mldsa.Supported {
		t.Run("deny-slh-profile-change-ML-DSA-44", func(t *testing.T) {
			testSLHReplacementCLI(t, "ML-DSA-44", "", 0,
				endpoint, clientTLSRootPath, issuerPath, passwordPath,
				renewedPath, keyPath, authorityID,
				adminProvisionerID, password, issuerDER, true)
		})
	}
}
