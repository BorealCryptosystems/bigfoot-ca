// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func TestSignatureKeyBeforeDispatch(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "subject.key")
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const max = 1 << 20
	if _, err := stageSignatureKey(target, signer, nil, max, false); err == nil {
		t.Fatal("unencrypted output accepted")
	}
	first, err := stageSignatureKey(target, signer, password, max, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.install(); err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte("ENCRYPTED")) {
			t.Fatal("missing protected replacement")
		}
		return b
	}
	old := read(target)
	_, next, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stageSignatureKey(target, next, password, max, false); err == nil {
		t.Fatal("overwrote existing key")
	}
	pending, err := stageSignatureKey(target, next, password, max, true)
	if err != nil {
		t.Fatal(err)
	}
	saved := read(pending.path)
	if !bytes.Equal(old, read(target)) || bytes.Equal(saved, old) {
		t.Fatal("original key not preserved before dispatch")
	}
	if err := os.WriteFile(pending.path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if pending.install() == nil || !bytes.Equal(old, read(target)) {
		t.Fatal("substituted replacement accepted")
	}
	if err := os.WriteFile(pending.path, saved, 0600); err != nil {
		t.Fatal(err)
	}
	if err := pending.install(); err != nil || !bytes.Equal(saved, read(target)) {
		t.Fatal("failed to install protected replacement")
	}
	if _, err := os.Stat(pending.path); !os.IsNotExist(err) {
		t.Fatal("second copy of protected key remains")
	}
}

func TestMixedRenewalIdentity(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, issuer.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		DNSNames: []string{"test.invalid"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
	}
	issue := func(l x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &l, ca, pub, issuer)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	old := issue(template)
	template.SerialNumber = big.NewInt(3)
	valid := compositeAPIResponse([][]byte{issue(template).Raw, root})
	anchor := filepath.Join(t.TempDir(), "issuer.crt")
	if err := os.WriteFile(anchor, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0600); err != nil {
		t.Fatal(err)
	}
	flags := flag.NewFlagSet("pinned", flag.ContinueOnError)
	flags.Var(new(cli.StringSlice), "expected-eku", "")
	flags.String("ca-root", "", "")
	ctx := cli.NewContext(cli.NewApp(), flags, nil)
	pair := tls.Certificate{Certificate: [][]byte{old.Raw, root}, Leaf: old}
	const endpoint = "https://127.0.0.1"
	if _, err := newRenewer(ctx, endpoint, pair, anchor); err == nil {
		t.Fatal("mixed credential accepted with only a transport root")
	}
	if err := ctx.Set("ca-root", anchor); err != nil {
		t.Fatal(err)
	}
	client, err := newRenewer(ctx, endpoint, pair, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer client.transport.CloseIdleConnections()
	if err := client.verifyIssuedSignature(valid, old.RawSubjectPublicKeyInfo); err != nil {
		t.Fatal(err)
	}
	if client.verifyIssuedSignature(valid, root) == nil {
		t.Fatal("unbound key accepted")
	}
	if err := checkMixedRenewalIdentity(old, root, valid); err != nil {
		t.Fatal(err)
	}
	if checkMixedRenewalIdentity(old, old.Raw, valid) == nil || checkMixedRenewalIdentity(old, root, nil) == nil {
		t.Fatal("unbound response accepted")
	}
	for name, change := range map[string]func(*x509.Certificate){
		"serial":  func(c *x509.Certificate) { c.SerialNumber = old.SerialNumber },
		"subject": func(c *x509.Certificate) { c.Subject.CommonName = "other" },
		"SAN":     func(c *x509.Certificate) { c.DNSNames = []string{"other.invalid"} },
		"usage":   func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
		"purpose": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning} },
	} {
		t.Run(name, func(t *testing.T) {
			c := template
			change(&c)
			if checkMixedRenewalIdentity(old, root, compositeAPIResponse([][]byte{issue(c).Raw, root})) == nil {
				t.Fatal("unexpected identity accepted")
			}
		})
	}
}
