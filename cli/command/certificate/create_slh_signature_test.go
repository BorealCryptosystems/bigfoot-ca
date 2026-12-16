// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/urfave/cli"
)

func TestSLHOfflineTemplateExplicitRSAPSSAndSHA1Refusal(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader,
		issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerPath := filepath.Join(folder, "issuer.crt")
	if err := os.WriteFile(issuerPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: issuerDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	privateBlock, err := pemutil.Serialize(issuerKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	issuerKeyPath := filepath.Join(folder, "issuer.key")
	if err := os.WriteFile(issuerKeyPath, pem.EncodeToMemory(privateBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(name, algorithm string) (string, error) {
		t.Helper()
		templatePath := filepath.Join(folder, name+".json")
		content := strings.TrimSuffix(x509util.DefaultLeafTemplate, "}") +
			`, "signatureAlgorithm":"` + algorithm + `"}`
		if err := os.WriteFile(templatePath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		certificatePath := filepath.Join(folder, name+".crt")
		keyPath := filepath.Join(folder, name+".key")
		set := flag.NewFlagSet("slh-explicit-signature", flag.ContinueOnError)
		for _, flagName := range []string{"kty", "template", "password-file",
			"ca", "ca-key", "ca-password-file"} {
			set.String(flagName, "", "")
		}
		arguments := []string{
			"--kty=" + profile.String(),
			"--template=" + templatePath,
			"--password-file=" + passwordPath,
			"--ca=" + issuerPath,
			"--ca-key=" + issuerKeyPath,
			"--ca-password-file=" + passwordPath,
			"leaf.example.invalid", certificatePath, keyPath,
		}
		if err := set.Parse(arguments); err != nil {
			t.Fatal(err)
		}
		return certificatePath, createAction(cli.NewContext(cli.NewApp(), set, nil))
	}
	issuedPath, err := run("pss", "SHA384-RSAPSS")
	if err != nil {
		t.Fatalf("explicit RSA-PSS template refused: %v", err)
	}
	issuedDER := readSLHOfflineTestCertificate(t, issuedPath)
	issued, err := x509.ParseCertificate(issuedDER)
	if err != nil || issued.SignatureAlgorithm != x509.SHA384WithRSAPSS {
		t.Fatalf("unexpected explicit signature algorithm: %v, %v", issued, err)
	}
	_, err = composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{issuedDER}, composite.ChainOptions{
			Time: time.Now(), Purpose: x509.ExtKeyUsageServerAuth,
			DERLimits:       composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000},
			MaxCertificates: 3, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		})
	if err != nil {
		t.Fatalf("RSA-PSS SLH subject chain invalid: %v", err)
	}
	refusedPath, err := run("sha1", "SHA1-RSA")
	if err == nil {
		t.Fatal("SHA-1 certificate template accepted")
	}
	if _, err := os.Stat(refusedPath); !os.IsNotExist(err) {
		t.Fatalf("SHA-1 refusal created certificate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(folder, "sha1.key")); !os.IsNotExist(err) {
		t.Fatalf("SHA-1 refusal created private key: %v", err)
	}
}
