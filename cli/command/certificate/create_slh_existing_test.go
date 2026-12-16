// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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

func TestCreateSLHOfflineWithExistingEncryptedOrPublicKey(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Hash)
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
	rootPath := filepath.Join(folder, "root.crt")
	rootKeyPath := filepath.Join(folder, "root.key")
	createSLHOfflineTestCertificate(t, profile.String(), profileRootCA,
		"root", rootPath, rootKeyPath, passwordPath, "", "")

	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	privateBlock, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || privateBlock.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("cannot prepare encrypted existing key: %v", err)
	}
	privatePEM := pem.EncodeToMemory(privateBlock)
	privatePath := filepath.Join(folder, "existing.key")
	if err := os.WriteFile(privatePath, privatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	publicDER, err := slhdsa.MarshalSPKI(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(folder, "existing.pub")
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if err := os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	plainPath := filepath.Join(folder, "plain.key")
	if err := os.WriteFile(plainPath, pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: publicDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	extraPath := filepath.Join(folder, "two-blocks.key")
	if err := os.WriteFile(extraPath, append(bytes.Clone(privatePEM), publicPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{plainPath, extraPath} {
		output := filepath.Join(folder, filepath.Base(path)+".crt")
		if err := runSLHExistingKeyCreate(t, profile.String(), path,
			output, passwordPath, rootPath, rootKeyPath,
			passwordPath, false); err == nil {
			t.Fatalf("invalid existing key accepted: %s", path)
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Fatalf("invalid key created certificate: %s, %v", path, err)
		}
	}

	wrongPassword := make([]byte, 32)
	if _, err := rand.Read(wrongPassword); err != nil {
		t.Fatal(err)
	}
	defer clear(wrongPassword)
	wrongPasswordPath := filepath.Join(folder, "wrong-password")
	if err := os.WriteFile(wrongPasswordPath, wrongPassword, 0o600); err != nil {
		t.Fatal(err)
	}
	wrongOutput := filepath.Join(folder, "wrong.crt")
	if err := runSLHExistingKeyCreate(t, profile.String(), privatePath,
		wrongOutput, wrongPasswordPath, rootPath, rootKeyPath,
		passwordPath, false); err == nil {
		t.Fatal("wrong decryption password accepted")
	}
	if _, err := os.Stat(wrongOutput); !os.IsNotExist(err) {
		t.Fatalf("wrong-password output was created: %v", err)
	}

	other, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Hash)
	if err != nil {
		t.Fatal(err)
	}
	mismatchOutput := filepath.Join(folder, "mismatch.crt")
	if err := runSLHExistingKeyCreate(t, other.String(), privatePath,
		mismatchOutput, passwordPath, rootPath, rootKeyPath,
		passwordPath, false); err == nil {
		t.Fatal("mismatched existing key profile accepted")
	}
	if _, err := os.Stat(mismatchOutput); !os.IsNotExist(err) {
		t.Fatalf("profile-mismatch output was created: %v", err)
	}

	privateOutput := filepath.Join(folder, "private.crt")
	if err := runSLHExistingKeyCreate(t, profile.String(), privatePath,
		privateOutput, passwordPath, rootPath, rootKeyPath,
		passwordPath, false); err != nil {
		t.Fatalf("existing encrypted key refused: %v", err)
	}
	publicOutput := filepath.Join(folder, "public.crt")
	if err := runSLHExistingKeyCreate(t, profile.String(), publicPath,
		publicOutput, "", rootPath, rootKeyPath,
		passwordPath, false); err == nil {
		t.Fatal("public key accepted without --skip-csr-signature")
	}
	if _, err := os.Stat(publicOutput); !os.IsNotExist(err) {
		t.Fatalf("public-key refusal created output: %v", err)
	}
	if err := runSLHExistingKeyCreate(t, profile.String(), publicPath,
		publicOutput, "", rootPath, rootKeyPath,
		passwordPath, true); err != nil {
		t.Fatalf("existing public key with explicit skip refused: %v", err)
	}
	for _, output := range []string{privateOutput, publicOutput} {
		certificate, err := x509.ParseCertificate(readSLHOfflineTestCertificate(t, output))
		if err != nil || !bytes.Equal(certificate.RawSubjectPublicKeyInfo, publicDER) {
			t.Fatalf("issued certificate does not bind existing key: %s, %v", output, err)
		}
	}
	current, err := os.ReadFile(privatePath)
	if err != nil || !bytes.Equal(current, privatePEM) {
		t.Fatal("existing encrypted private key changed")
	}
	current, err = os.ReadFile(publicPath)
	if err != nil || !bytes.Equal(current, publicPEM) {
		t.Fatal("existing public key changed")
	}
}

func TestSLHOfflineSubjectCSRProvesSelectedKey(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	first, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: "leaf.example.invalid"}}
	if err := proveSLHOfflineSubject(template, first, second.PublicKey(), limits); err == nil {
		t.Fatal("CSR from a different key was accepted")
	}
	otherProfile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Hash)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := slhdsa.GenerateKey(rand.Reader, otherProfile)
	if err != nil {
		t.Fatal(err)
	}
	if err := proveSLHOfflineSubject(template, first, otherKey.PublicKey(), limits); err == nil {
		t.Fatal("CSR with a different SLH profile was accepted")
	}
	if err := proveSLHOfflineSubject(template, first, first.PublicKey(), limits); err != nil {
		t.Fatalf("matching CSR possession proof failed: %v", err)
	}
	if err := proveSLHOfflineSubject(template, nil, first.PublicKey(), limits); err == nil {
		t.Fatal("missing private key was accepted without explicit skip")
	}
}

func runSLHExistingKeyCreate(t *testing.T, profile, keyPath, output,
	passwordPath, rootPath, rootKeyPath, rootPasswordPath string,
	skipSignature bool,
) error {
	t.Helper()
	set := flag.NewFlagSet("slh-existing-key", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("key", "", "")
	set.String("profile", "", "")
	set.String("password-file", "", "")
	set.String("ca", "", "")
	set.String("ca-key", "", "")
	set.String("ca-password-file", "", "")
	set.Bool("skip-csr-signature", false, "")
	arguments := []string{
		"--kty=" + profile,
		"--key=" + keyPath,
		"--profile=" + profileLeaf,
		"--ca=" + rootPath,
		"--ca-key=" + rootKeyPath,
		"--ca-password-file=" + rootPasswordPath,
	}
	if passwordPath != "" {
		arguments = append(arguments, "--password-file="+passwordPath)
	}
	if skipSignature {
		arguments = append(arguments, "--skip-csr-signature")
	}
	arguments = append(arguments, "leaf.example.invalid", output)
	if err := set.Parse(arguments); err != nil {
		return err
	}
	return createAction(cli.NewContext(cli.NewApp(), set, nil))
}
