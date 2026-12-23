// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

func TestSLHCertificateInputLimits(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	limits := composite.DERLimits{
		MaxBytes:    1 << 20,
		MaxDepth:    32,
		MaxElements: 10000,
	}
	certificateDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SLH root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, key.PublicKey(), key, limits)
	if err != nil {
		t.Fatal(err)
	}
	requestDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "SLH request"},
	}, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name  string
		block string
		der   []byte
	}{
		{"certificate", "CERTIFICATE", certificateDER},
		{"request", "CERTIFICATE REQUEST", requestDER},
	} {
		t.Run(item.name, func(t *testing.T) {
			encoded := pem.EncodeToMemory(&pem.Block{Type: item.block, Bytes: item.der})
			path := filepath.Join(t.TempDir(), item.name+".pem")
			if err := os.WriteFile(path, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			if kind := boundedCertificateKind(encoded, 1<<20, 1<<20); kind != "slh" {
				t.Fatalf("classified as %q", kind)
			}
			if _, err := readCertificateInputWithSLHLimit(path, 1, int64(len(encoded))); err != nil {
				t.Fatalf("SLH at configured limit refused: %v", err)
			}
			if _, err := readCertificateInputWithSLHLimit(path, 1, int64(len(encoded)-1)); err == nil || !strings.Contains(err.Error(), "--slh-max-bytes") {
				t.Fatalf("oversized SLH input accepted: %v", err)
			}
		})
	}
	for _, format := range []string{"text", "json", "pem"} {
		set := flag.NewFlagSet("inspect", flag.ContinueOnError)
		set.String("format", "", "")
		if err := set.Parse([]string{"--format=" + format}); err != nil {
			t.Fatal(err)
		}
		ctx := cli.NewContext(cli.NewApp(), set, nil)
		var output bytes.Buffer
		cert, err := x509.ParseCertificate(certificateDER)
		if err != nil {
			t.Fatal(err)
		}
		if err := inspectCertificates(ctx, []*x509.Certificate{cert}, &output); err != nil {
			t.Fatalf("inspect SLH certificate %s: %v", format, err)
		}
		if format != "pem" && !strings.Contains(output.String(), profile.String()) {
			t.Fatalf("SLH certificate %s omitted profile", format)
		}
		output.Reset()
		csr, err := x509.ParseCertificateRequest(requestDER)
		if err != nil {
			t.Fatal(err)
		}
		if err := inspectCertificateRequest(ctx, csr, &output); err != nil {
			t.Fatalf("inspect SLH request %s: %v", format, err)
		}
		if format != "pem" && !strings.Contains(output.String(), profile.String()) {
			t.Fatalf("SLH request %s omitted profile", format)
		}
	}
	modifiedRequest := append([]byte(nil), requestDER...)
	modifiedRequest[len(modifiedRequest)-1] ^= 1
	invalidCSR, err := x509.ParseCertificateRequest(modifiedRequest)
	if err == nil {
		if handled, err := inspectSLHRequest(&bytes.Buffer{}, invalidCSR,
			"text", false, 1<<20); !handled || err == nil {
			t.Fatalf("altered request inspection succeeded: %v", err)
		}
	}
	classicPublic, classicPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "classical leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	classicDER, err := x509.CreateCertificate(rand.Reader, classicTemplate,
		classicTemplate, classicPublic, classicPrivate)
	if err != nil {
		t.Fatal(err)
	}
	signedClassicDER, err := composite.CreateSLHCertificateFromIssuer(
		classicTemplate, certificateDER, classicPublic, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	signedClassic, err := x509.ParseCertificate(signedClassicDER)
	if err != nil {
		t.Fatal(err)
	}
	handled, inspected, err := inspectSLHCertificate(signedClassic, 1<<20)
	if err != nil || !handled || inspected.SignatureAlgorithm.Name != profile.String() ||
		inspected.SubjectKeyInfo.KeyAlgorithm.OID != "1.3.101.112" {
		t.Fatalf("classical subject signed by SLH inspection: %v, %#v", err, inspected)
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: classicDER,
	}), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificateDER,
	})...)
	if kind := boundedCertificateKind(bundle, 1<<20, 1<<20); kind != "slh" {
		t.Fatalf("mixed chain classified as %q", kind)
	}
	path := filepath.Join(t.TempDir(), "classical-leaf-slh-issuer.pem")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCertificateInputWithSLHLimit(path, 1, int64(len(bundle)-1)); err == nil || !strings.Contains(err.Error(), "--slh-max-bytes") {
		t.Fatalf("oversized mixed chain accepted: %v", err)
	}
}
