// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestGenerateRenewTokenRefusesSLHCertificate(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "slh-token.example.invalid"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}, nil, key.PublicKey(), key, composite.DERLimits{
		MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "slh.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("slh-token", flag.ContinueOnError)
	set.String("x5c-cert", "", "")
	set.String("x5c-key", "", "")
	if err := set.Parse([]string{
		"--x5c-cert=" + path, "--x5c-key=unused.key",
	}); err != nil {
		t.Fatal(err)
	}
	_, err = generateRenewToken(cli.NewContext(cli.NewApp(), set, nil),
		"https://ca.example.invalid/renew", "")
	if err == nil || !strings.Contains(err.Error(), "versioned application proof") {
		t.Fatalf("SLH legacy token was not refused explicitly: %v", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateSLHCertificateFromIssuer(
		&x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "classic-subject.example.invalid"},
			DNSNames:     []string{"classic-subject.example.invalid"},
			NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, der, public, key, composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		})
	if err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(t.TempDir(), "classic-under-slh.crt")
	if err := os.WriteFile(leafPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: leafDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		clear(secret)
		t.Fatal(err)
	}
	password := make([]byte, hex.EncodedLen(len(secret)))
	hex.Encode(password, secret)
	clear(secret)
	defer clear(password)
	keyBlock, err := pemutil.Serialize(private,
		pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "classic.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(keyBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	passwordPath := filepath.Join(t.TempDir(), "key.pass")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	x5cSet := flag.NewFlagSet("slh-x5c-token", flag.ContinueOnError)
	x5cSet.String("x5c-cert", "", "")
	x5cSet.String("x5c-key", "", "")
	x5cSet.String("password-file", "", "")
	if err := x5cSet.Parse([]string{
		"--x5c-cert=" + leafPath,
		"--x5c-key=" + keyPath,
		"--password-file=" + passwordPath,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = generateX5CToken(cli.NewContext(cli.NewApp(), x5cSet, nil),
		&provisioner.X5C{Name: "x5c"}, SignType, tokenAttrs{})
	if err == nil || !strings.Contains(err.Error(), "versioned application proof") {
		t.Fatalf("SLH-signed X5C legacy token was not refused: %v", err)
	}
}
