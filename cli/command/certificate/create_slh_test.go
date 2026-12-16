// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestCreateSLHCSRLocal(t *testing.T) {
	for _, profile := range []slhdsa.Profile{
		mustSLHProfile(t, slhdsa.SHA2_128s, slhdsa.Pure),
		mustSLHProfile(t, slhdsa.SHA2_256f, slhdsa.Hash),
	} {
		t.Run(profile.String(), func(t *testing.T) {
			folder := t.TempDir()
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				t.Fatal(err)
			}
			defer clear(secret)
			password := []byte(base64.RawStdEncoding.EncodeToString(secret))
			defer clear(password)
			passwordPath := filepath.Join(folder, "password.txt")
			if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
				t.Fatal(err)
			}
			set := flag.NewFlagSet("slh-csr", flag.ContinueOnError)
			set.String("kty", "", "")
			set.String("password-file", "", "")
			set.Bool("csr", false, "")
			if err := set.Parse([]string{
				"--kty=" + profile.String(), "--password-file=" + passwordPath, "--csr",
			}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			csrPath := filepath.Join(folder, "request.csr")
			keyPath := filepath.Join(folder, "request.key")
			if err := createSLHCertificateRequest(ctx,
				"test.example.invalid", csrPath, keyPath); err != nil {
				t.Fatal(err)
			}
			encoded, err := os.ReadFile(csrPath)
			if err != nil {
				t.Fatal(err)
			}
			block, trailing := pem.Decode(encoded)
			if block == nil || block.Type != "CERTIFICATE REQUEST" || len(trailing) != 0 {
				t.Fatal("invalid CSR PEM")
			}
			limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
			request, err := composite.ParseSLHCertificateRequest(block.Bytes, limits)
			if err != nil || request.VerifySignature() != nil || request.PublicKey().Profile() != profile {
				t.Fatalf("generated SLH CSR: %v", err)
			}
			keyPEM, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			privateBlock, _ := pem.Decode(keyPEM)
			if privateBlock == nil || privateBlock.Type != "ENCRYPTED PRIVATE KEY" {
				t.Fatal("SLH private key was not encrypted")
			}
			if _, err := pemutil.Parse(keyPEM, pemutil.WithPassword(password)); err != nil {
				t.Fatalf("encrypted SLH key did not reopen: %v", err)
			}
			if err := createSLHCertificateRequest(ctx,
				"test.example.invalid", keyPath, keyPath); err == nil {
				t.Fatal("CSR overwrote private key")
			}
		})
	}
}

func mustSLHProfile(t *testing.T, set slhdsa.ParameterSet, mode slhdsa.Mode) slhdsa.Profile {
	t.Helper()
	profile, err := slhdsa.ProfileFor(set, mode)
	if err != nil {
		t.Fatal(err)
	}
	return profile
}
