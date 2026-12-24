// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
)

func TestCompositeIdentitySignedRequest(t *testing.T) {
	issuerKey, err := composite.Generate(composite.MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	defer issuerKey.Destroy()
	subjectKey, err := composite.Generate(composite.MLDSA65P256)
	if err != nil {
		t.Fatal(err)
	}
	defer subjectKey.Destroy()
	issuer, err := issuerKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	subject, err := subjectKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootDER, err := composite.CreateCertificate(&x509.Certificate{
		Subject: pkix.Name{CommonName: "Root"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuer, issuerKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composite.ParseCertificate(rootDER, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite", flag.ContinueOnError)
	set.String("ca-root", rootPath, "")
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf.example.test"}, DNSNames: []string{"leaf.example.test"},
	}
	der, err := composite.CreateCertificateRequest(template, subjectKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := composite.ParseCertificateRequest(der, compositeCLILimits)
	if err != nil || csr.VerifySignature(subject) != nil {
		t.Fatal("invalid test CSR")
	}
	request, err := csr.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"exact", "subject", "extra", "missing", "unknown-name", "unrequested-usage", "missing-usage", "duplicate-usage"} {
		t.Run(scenario, func(t *testing.T) {
			leaf := &x509.Certificate{
				Subject: template.Subject, DNSNames: template.DNSNames, SerialNumber: big.NewInt(2),
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			switch scenario {
			case "subject":
				leaf.Subject.Organization = []string{"foreign"}
			case "extra":
				leaf.DNSNames = []string{"leaf.example.test", "extra.example.test"}
			case "missing":
				leaf.DNSNames = nil
			case "unknown-name":
				names, err := asn1.Marshal([]asn1.RawValue{
					{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("leaf.example.test")},
					{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}},
				})
				if err != nil {
					t.Fatal(err)
				}
				leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}}
			case "unrequested-usage":
				leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageCodeSigning)
			case "missing-usage":
				leaf.ExtKeyUsage = nil
			case "duplicate-usage":
				leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			}
			issuedDER, err := composite.CreateCertificateFromIssuer(leaf, root, subject, issuerKey, compositeCLILimits)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := composite.ParseCertificate(issuedDER, compositeCLILimits)
			if err != nil || issued.VerifySignature(issuer) != nil {
				t.Fatal("invalid signed fixture")
			}
			metadata, err := issued.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			pathErr := validateCompositeSignResponse(ctx, subject.Profile(), subject, compositeAPIResponse([][]byte{issuedDER, rootDER}))
			identityErr := validateRequestedIdentity(ctx, request, metadata)
			if scenario == "exact" {
				if pathErr != nil || identityErr != nil {
					t.Fatalf("valid certificate refused: %v, %v", pathErr, identityErr)
				}
			} else if pathErr == nil && identityErr == nil {
				t.Fatal("accepted a signed response with a changed identity or purpose")
			}
		})
	}
}

func TestCompositeRekeyRetainsChainOnLateCollision(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "new.crt"), filepath.Join(dir, "new.key")
	marker := []byte("existing file")
	for _, p := range []string{certPath, keyPath} {
		if err := os.WriteFile(p, marker, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	public := compositeBundle(compositeAPIChain(chain))
	err := installCompositeRekey(certPath, keyPath, public)
	files, globErr := filepath.Glob(filepath.Join(dir, ".bigfoot-rekey-*.crt"))
	if err == nil || globErr != nil || len(files) != 1 || !strings.Contains(err.Error(), filepath.Base(files[0])) {
		t.Fatal("late installation collision was not reported with a recovery file")
	}
	for path, want := range map[string][]byte{certPath: marker, keyPath: marker, files[0]: public} {
		data, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatal("incorrect recovery data or modified inputs")
		}
	}
}
