// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestInitMTCCACertificate(t *testing.T) {
	directory := t.TempDir()
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	rootPublic, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "offline root"},
		NotBefore:             start.Add(-24 * time.Hour),
		NotAfter:              start.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	rootKeyDER, err := x509.MarshalPKCS8PrivateKey(rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	public := caKey.Public().(*mldsa.PublicKey)
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writePEM := func(name, kind string, der []byte) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: kind, Bytes: der,
		}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rootPath := writePEM("root.pem", "CERTIFICATE", rootDER)
	keyPath := writePEM("root-key.pem", "PRIVATE KEY", rootKeyDER)
	publicPath := writePEM("mtc-public.pem", "PUBLIC KEY", publicDER)
	output := filepath.Join(directory, "mtc-ca.pem")
	caID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	prefix := "https://ca.example.test/mtc"
	args := []string{
		"--mtc-ca-certificate", output,
		"--root", rootPath, "--key", keyPath,
		"--mtc-ca-public", publicPath,
		"--mtc-ca-id", base64.StdEncoding.EncodeToString(caID),
		"--mtc-log-number", "1", "--mtc-max-entries", "8",
		"--mtc-prefix-url", prefix,
		"--mtc-not-before", start.Format(time.RFC3339),
		"--mtc-not-after", start.Add(24 * time.Hour).Format(time.RFC3339),
	}
	run := func(arguments []string) error {
		t.Helper()
		set := flag.NewFlagSet("init", flag.ContinueOnError)
		for _, option := range initCommand().Flags {
			option.Apply(set)
		}
		if err := set.Parse(arguments); err != nil {
			return err
		}
		return initAction(cli.NewContext(cli.NewApp(), set, nil))
	}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 || bytes.Contains(encoded, []byte("PRIVATE KEY")) {
		t.Fatal("public artifact is not exactly one certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issuer, err := certificate.ValidateConfiguredMTCIssuer(block.Bytes,
		caID, public, 1, 8, roots, start)
	if err != nil || !transport.HasC2SPPrefixURL(issuer, prefix) ||
		!bytes.Equal(issuer.SubjectKeyId, caID) ||
		!bytes.Equal(issuer.AuthorityKeyId, root.SubjectKeyId) {
		t.Fatalf("generated intermediate refused: %v", err)
	}
	t.Run("explicit delegated range", func(t *testing.T) {
		rangeArgs := append([]string(nil), args...)
		rangeArgs[1] = filepath.Join(directory, "mtc-range.pem")
		if err := run(append(rangeArgs, "--mtc-last-log-number", "3")); err != nil {
			t.Fatal(err)
		}
		encodedRange, err := os.ReadFile(rangeArgs[1])
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(encodedRange)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			t.Fatal("range artifact is not one public certificate")
		}
		if _, err := certificate.ValidateConfiguredMTCIssuerRange(block.Bytes,
			caID, public, 1, 3, 8, roots, start); err != nil {
			t.Fatalf("range certificate refused: %v", err)
		}
		if _, err := certificate.ValidateConfiguredMTCIssuerRange(block.Bytes,
			caID, public, 1, 4, 8, roots, start); err == nil {
			t.Fatal("certificate allowed an extra log")
		}
		for _, last := range []string{"", "0", "65536", "-1", "x", "000003"} {
			invalid := append([]string(nil), args...)
			invalid[1] = filepath.Join(directory, "invalid-range.pem")
			if err := run(append(invalid, "--mtc-last-log-number", last)); err == nil {
				t.Fatalf("invalid last log %q accepted", last)
			}
			if _, err := os.Stat(invalid[1]); !os.IsNotExist(err) {
				t.Fatal("invalid range produced an output file")
			}
		}
		if err := run([]string{"--mtc-last-log-number", "3"}); err == nil {
			t.Fatal("range flag without explicit certificate creation accepted")
		}
	})
	sameKeyRootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyRoot, err := x509.ParseCertificate(sameKeyRootDER)
	if err != nil {
		t.Fatal(err)
	}
	encodedPrefix, err := transport.EncodeC2SPPrefixURLs([]string{prefix})
	if err != nil {
		t.Fatal(err)
	}
	foreignRootPublic, wrongRootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createMTCIntermediate(root, wrongRootPrivate, public,
		caID, 1, 1, 8, encodedPrefix, []string{prefix}, start,
		start.Add(24*time.Hour)); err == nil {
		t.Fatal("unmatched root signing key accepted")
	}
	foreignRootTemplate := *rootTemplate
	foreignRootTemplate.Subject = pkix.Name{CommonName: "foreign root"}
	foreignRootDER, err := x509.CreateCertificate(rand.Reader,
		&foreignRootTemplate, &foreignRootTemplate, foreignRootPublic,
		wrongRootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	foreignRoot, err := x509.ParseCertificate(foreignRootDER)
	if err != nil {
		t.Fatal(err)
	}
	nonSelfSignedDER, err := x509.CreateCertificate(rand.Reader,
		rootTemplate, foreignRoot, rootPublic, wrongRootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	nonSelfSignedRoot, err := x509.ParseCertificate(nonSelfSignedDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createMTCIntermediate(nonSelfSignedRoot, rootPrivate,
		public, caID, 1, 1, 8, encodedPrefix, []string{prefix}, start,
		start.Add(24*time.Hour)); err == nil {
		t.Fatal("root not signed by its own key accepted")
	}
	rootWithoutSKI := *root
	rootWithoutSKI.SubjectKeyId = nil
	if _, err := createMTCIntermediate(&rootWithoutSKI, rootPrivate,
		public, caID, 1, 1, 8, encodedPrefix, []string{prefix}, start,
		start.Add(24*time.Hour)); err == nil {
		t.Fatal("root without subject key identifier accepted")
	}
	rootWithoutSubCATemplate := *rootTemplate
	rootWithoutSubCATemplate.MaxPathLenZero = true
	rootWithoutSubCADER, err := x509.CreateCertificate(rand.Reader,
		&rootWithoutSubCATemplate, &rootWithoutSubCATemplate,
		rootPublic, rootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	rootWithoutSubCA, err := x509.ParseCertificate(rootWithoutSubCADER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createMTCIntermediate(rootWithoutSubCA, rootPrivate,
		public, caID, 1, 1, 8, encodedPrefix, []string{prefix}, start,
		start.Add(24*time.Hour)); err == nil {
		t.Fatal("root with path length zero accepted")
	}
	if _, err := createMTCIntermediate(sameKeyRoot, caKey, public,
		caID, 1, 1, 8, encodedPrefix, []string{prefix}, start,
		start.Add(24*time.Hour)); err == nil {
		t.Fatal("MTC cosigner key was allowed to sign the CA certificate")
	}
	if err := run(args); err == nil {
		t.Fatal("existing certificate file overwritten")
	}
	if err := run([]string{"--mtc-ca-id", base64.StdEncoding.EncodeToString(caID)}); err == nil {
		t.Fatal("MTC option without explicit certificate mode accepted")
	}
	incompatibleArgs := append([]string(nil), args...)
	incompatibleArgs[1] = filepath.Join(directory, "incompatible.pem")
	if err := run(append(incompatibleArgs, "--acme")); err == nil {
		t.Fatal("incompatible CA initialization option accepted")
	}
	if _, err := os.Stat(incompatibleArgs[1]); !os.IsNotExist(err) {
		t.Fatal("incompatible option created an output file")
	}
	passwordPath := filepath.Join(directory, "root-password")
	if err := os.WriteFile(passwordPath, []byte("test password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plaintextPasswordArgs := append([]string(nil), args...)
	plaintextPasswordArgs[1] = filepath.Join(directory, "plaintext-password.pem")
	if err := run(append(plaintextPasswordArgs,
		"--key-password-file", passwordPath)); err == nil {
		t.Fatal("password file silently accepted for plaintext root key")
	}
	if _, err := os.Stat(plaintextPasswordArgs[1]); !os.IsNotExist(err) {
		t.Fatal("plaintext password misuse created an output file")
	}
	encryptedKey, err := pemutil.Serialize(rootPrivate,
		pemutil.WithPassword([]byte("test password")))
	if err != nil {
		t.Fatal(err)
	}
	encryptedPath := filepath.Join(directory, "encrypted-root-key.pem")
	if err := os.WriteFile(encryptedPath, pem.EncodeToMemory(encryptedKey),
		0600); err != nil {
		t.Fatal(err)
	}
	encryptedArgs := append([]string(nil), args...)
	encryptedArgs[1] = filepath.Join(directory, "encrypted-root-ca.pem")
	for i, value := range encryptedArgs {
		if value == keyPath {
			encryptedArgs[i] = encryptedPath
		}
	}
	encryptedArgs = append(encryptedArgs, "--key-password-file", passwordPath)
	if err := run(encryptedArgs); err != nil {
		t.Fatalf("encrypted root key rejected: %v", err)
	}
	wrongPasswordPath := filepath.Join(directory, "wrong-password")
	emptyPasswordPath := filepath.Join(directory, "empty-password")
	if err := os.WriteFile(wrongPasswordPath, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyPasswordPath, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name     string
		password string
	}{
		{"missing", ""},
		{"wrong", wrongPasswordPath},
		{"empty", emptyPasswordPath},
	} {
		t.Run(check.name+" encrypted password", func(t *testing.T) {
			candidate := append([]string(nil), encryptedArgs[:len(encryptedArgs)-2]...)
			candidate[1] = filepath.Join(directory, check.name+"-password.pem")
			if check.password != "" {
				candidate = append(candidate, "--key-password-file", check.password)
			}
			if err := run(candidate); err == nil {
				t.Fatal("invalid encrypted root password accepted")
			}
			if _, err := os.Stat(candidate[1]); !os.IsNotExist(err) {
				t.Fatal("invalid password created an output file")
			}
		})
	}
	_, anotherRootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anotherRootDER, err := x509.MarshalPKCS8PrivateKey(anotherRootPrivate)
	if err != nil {
		t.Fatal(err)
	}
	anotherRootPath := writePEM("another-root-key.pem", "PRIVATE KEY", anotherRootDER)
	edPublicDER, err := x509.MarshalPKIXPublicKey(rootPublic)
	if err != nil {
		t.Fatal(err)
	}
	wrongPublicPath := writePEM("wrong-public.pem", "PUBLIC KEY", edPublicDER)
	if current, err := os.ReadFile(output); err != nil || !bytes.Equal(encoded, current) {
		t.Fatal("existing certificate changed")
	}
	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{"bad URL", prefix, "http://ca.example.test/mtc"},
		{"oversized capacity", "8", "281474976710656"},
		{"wrong root key", keyPath, anotherRootPath},
		{"wrong public key type", publicPath, wrongPublicPath},
		{"malformed CA ID", base64.StdEncoding.EncodeToString(caID), "!!!"},
		{"validity outside root", start.Add(24 * time.Hour).Format(time.RFC3339),
			start.Add(400 * 24 * time.Hour).Format(time.RFC3339)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := append([]string(nil), args...)
			candidate[1] = filepath.Join(directory, tc.name+".pem")
			for i, value := range candidate {
				if value == tc.from {
					candidate[i] = tc.to
				}
			}
			if err := run(candidate); err == nil {
				t.Fatal("invalid MTC CA request accepted")
			}
			if _, err := os.Stat(candidate[1]); !os.IsNotExist(err) {
				t.Fatal("invalid request created an output file")
			}
		})
	}
}
