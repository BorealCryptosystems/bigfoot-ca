// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestSLHPasswordClearsTrimmedBuffer(t *testing.T) {
	secret := randomSLHOfflinePassword(t)
	defer clear(secret)
	path := filepath.Join(t.TempDir(), "password")
	encoded := append(bytes.Clone(secret), ' ', '\n', '\t')
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	password, err := slhOfflinePassword(path, int64(len(encoded)))
	if err != nil || !bytes.Equal(password, secret) {
		t.Fatalf("password trim failed: %v", err)
	}
	clear(password)
	for _, value := range password[:cap(password)] {
		if value != 0 {
			t.Fatal("controlled password buffer retains bytes after clear")
		}
	}
	if _, err := slhOfflinePassword(path, int64(len(encoded)-1)); err == nil {
		t.Fatal("oversized password file accepted")
	}
}

func TestSLHCSRandIssuerRejectSymlinkedOutputParents(t *testing.T) {
	folder := t.TempDir()
	realParent := filepath.Join(folder, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(folder, "alias")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	first := filepath.Join(realParent, "out.pem")
	second := filepath.Join(aliasParent, "out.pem")
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	passwordPath := filepath.Join(folder, "password")
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	csrFlags := flag.NewFlagSet("slh-csr-symlink", flag.ContinueOnError)
	csrFlags.String("kty", "", "")
	csrFlags.String("password-file", "", "")
	csrFlags.Bool("csr", false, "")
	if err := csrFlags.Parse([]string{
		"--kty=" + profile.String(), "--password-file=" + passwordPath, "--csr",
	}); err != nil {
		t.Fatal(err)
	}
	if err := createSLHCertificateRequest(
		cli.NewContext(cli.NewApp(), csrFlags, nil), "leaf.example.invalid", first, second,
	); err == nil {
		t.Fatal("CSR and key output alias accepted")
	}
	issuerFlags := flag.NewFlagSet("slh-issuer-symlink", flag.ContinueOnError)
	issuerFlags.String("ca", "", "")
	issuerFlags.String("ca-key", "", "")
	if err := issuerFlags.Parse([]string{
		"--ca=" + filepath.Join(folder, "issuer.crt"),
		"--ca-key=" + filepath.Join(folder, "issuer.key"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := createCertificateWithSLHIssuer(
		cli.NewContext(cli.NewApp(), issuerFlags, nil), "leaf", first, second,
	); err == nil {
		t.Fatal("SLH issuer certificate and key output alias accepted")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("aliased output was created: %v", err)
	}
}

func TestSLHOfflineAllowsEqualValidityLikeStepCA(t *testing.T) {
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
	instant := time.Now().UTC().Truncate(time.Second).Add(time.Hour).Format(time.RFC3339)
	flags := flag.NewFlagSet("slh-equal-validity", flag.ContinueOnError)
	flags.String("kty", "", "")
	flags.String("profile", "", "")
	flags.String("password-file", "", "")
	flags.String("not-before", "", "")
	flags.String("not-after", "", "")
	if err := flags.Parse([]string{
		"--kty=" + profile.String(), "--profile=" + profileRootCA,
		"--password-file=" + passwordPath,
		"--not-before=" + instant, "--not-after=" + instant,
	}); err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(folder, "root.crt")
	keyPath := filepath.Join(folder, "root.key")
	if err := createSLHCertificateOffline(
		cli.NewContext(cli.NewApp(), flags, nil), "root", certificatePath, keyPath,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(certificatePath); err != nil {
		t.Fatal(err)
	}
}
