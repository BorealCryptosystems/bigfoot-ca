// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/urfave/cli"
)

func usageContext(t *testing.T, names ...string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet("usage", flag.ContinueOnError)
	utils.ExpectedEKUFlag().Apply(set)
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	for _, name := range names {
		if err := ctx.Set("expected-eku", name); err != nil {
			t.Fatal(err)
		}
	}
	return ctx
}

func TestExpectedEKUContexts(t *testing.T) {
	for _, bad := range [][]string{{"any"}, {""}, {"clientAuth", "CLIENTAUTH"}, {"serverAuth,clientAuth"}, {"unknown"}} {
		if _, err := utils.ExpectedEKUs(usageContext(t, bad...)); err == nil {
			t.Fatal("invalid usage accepted")
		}
	}
	for _, tc := range []struct {
		labels []string
		want   []x509.ExtKeyUsage
	}{
		{nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{[]string{"clientAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{[]string{"clientAuth", "serverAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}},
	} {
		got, err := utils.ExpectedEKUs(usageContext(t, tc.labels...))
		if err != nil || !slices.Equal(tc.want, got) {
			t.Fatal("wrong CLI purpose")
		}
	}
	old := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning}}
	ctx := usageContext(t)
	if err := utils.PreserveExpectedEKUs(ctx, old); err != nil {
		t.Fatal(err)
	}
	if got, err := utils.ExpectedEKUs(ctx); err != nil || !slices.Equal(got, old.ExtKeyUsage) {
		t.Fatal("did not preserve old usages")
	}
	if utils.PreserveExpectedEKUs(usageContext(t, "serverAuth"), old) == nil {
		t.Fatal("allowed a different purpose")
	}
	clientOnly, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}})
	if err != nil {
		t.Fatal(err)
	}
	csr := &x509.CertificateRequest{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: clientOnly}}}
	if utils.CheckCSRUsages(usageContext(t), csr) == nil || utils.CheckCSRUsages(usageContext(t, "clientAuth"), csr) != nil {
		t.Fatal("signed EKU not enforced")
	}
}

func TestExpectedEKUPath(t *testing.T) {
	now := time.Now()
	newCert := func(serial int64, parent *x509.Certificate, key ed25519.PrivateKey, isCA bool, usages ...x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			Subject:      pkix.Name{CommonName: big.NewInt(serial).String() + ".test"},
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: isCA, ExtKeyUsage: usages,
		}
		if isCA {
			tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		}
		if parent == nil {
			parent, key = tpl, priv
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, priv
	}
	root, key := newCert(1, nil, nil, true)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	for _, tc := range []struct {
		name    string
		purpose x509.ExtKeyUsage
	}{
		{"clientAuth", x509.ExtKeyUsageClientAuth},
		{"serverAuth", x509.ExtKeyUsageServerAuth},
		{"codeSigning", x509.ExtKeyUsageCodeSigning},
		{"emailProtection", x509.ExtKeyUsageEmailProtection},
		{"timeStamping", x509.ExtKeyUsageTimeStamping},
		{"ocspSigning", x509.ExtKeyUsageOCSPSigning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, signer := newCert(2, root, key, true, tc.purpose)
			other := x509.ExtKeyUsageServerAuth
			otherName := "serverAuth"
			if tc.purpose == other {
				other = x509.ExtKeyUsageClientAuth
				otherName = "clientAuth"
			}
			leaf, _ := newCert(3, issuer, signer, false, tc.purpose, other)
			opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), CurrentTime: now}
			opts.Intermediates.AddCert(issuer)
			for _, labels := range [][]string{{tc.name}, {tc.name, otherName}, {otherName, tc.name}} {
				ctx := usageContext(t, labels...)
				usages, err := utils.ExpectedEKUs(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, mixedErr := verifySigningChain(ctx, root.Raw, [][]byte{leaf.Raw, issuer.Raw}, compositeCLILimits, now)
				nativeErr := utils.VerifyNativeUsages(leaf, opts, usages)
				if (mixedErr == nil) != (len(labels) == 1) || (nativeErr == nil) != (len(labels) == 1) {
					t.Fatalf("intermediate restriction not enforced, mixed %v, native %v", mixedErr, nativeErr)
				}
			}
		})
	}
}

func TestExpectedEKUPreflight(t *testing.T) {
	for _, kty := range []string{"OKP", "SLH-DSA-SHA2-128f", "id-MLDSA65-ECDSA-P256-SHA512"} {
		t.Run(kty, func(t *testing.T) {
			dir := t.TempDir()
			path := func(name string) string { return filepath.Join(dir, name) }
			for _, name := range []string{"password", "account-password"} {
				if err := os.WriteFile(path(name), []byte(rand.Text()), 0600); err != nil {
					t.Fatal(err)
				}
			}
			app := cli.NewApp()
			app.Commands = []cli.Command{certificateCommand()}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "service.test"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path("service"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"bigfoot", "certificate", "--kty=" + kty, "--expected-eku=clientAuth", "--root=" + path("service"), "--ca-root=" + path("missing"),
				"--acme=https://127.0.0.1:1/acme/test/directory", "--acme-account-file=" + path("account"), "--acme-account-password-file=" + path("account-password"),
				"--password-file=" + path("password"), "127.0.0.1", path("leaf"), path("key")}
			if err := app.Run(args); err == nil {
				t.Fatal("missing anchor accepted")
			}
			for _, name := range []string{"key", "leaf", "account", "leaf.order"} {
				if _, err := os.Lstat(path(name)); !os.IsNotExist(err) {
					t.Fatalf("%s created before anchor validation", name)
				}
			}
		})
	}
}

func TestExpectedEKUInstallation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "leaf")
	if err := installIssuedCertificate(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := installIssuedCertificate(path, []byte("replacement")); err == nil {
		t.Fatal("overwrote existing certificate")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "original" {
		t.Fatal("original damaged")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("staged certificate left behind")
	}
}
