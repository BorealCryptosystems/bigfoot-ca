// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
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

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestKEMLifecycleInputSelectsOnlyKEMCertificate(t *testing.T) {
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test root"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := softcas.New(context.Background(), apiv1.Options{
		CertificateChain: []*x509.Certificate{root}, Signer: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	subject, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	response, err := issuer.CreateKEMCertificate(&apiv1.CreateKEMCertificateRequest{
		Template: &x509.Certificate{
			Subject:  pkix.Name{CommonName: "service.example.test"},
			DNSNames: []string{"service.example.test"},
			KeyUsage: x509.KeyUsageKeyEncipherment,
		},
		Subject:  subject,
		Lifetime: time.Hour,
		Limits: composite.DERLimits{
			MaxBytes: composite.MaxTransportChainDERBytes,
			MaxDepth: 32, MaxElements: 10000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kem.crt")
	encoded := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: response.Certificate.RawDER(),
	})
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if selected, err := kemLifecycleInput(path); err != nil || !selected {
		t.Fatalf("ML-KEM certificate missed by CLI dispatch: %v", err)
	}
	classicPath := filepath.Join(t.TempDir(), "classic.crt")
	if err := os.WriteFile(classicPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	if selected, err := kemLifecycleInput(classicPath); err != nil || selected {
		t.Fatalf("classical certificate entered ML-KEM dispatch: %v", err)
	}
	arguments := flag.NewFlagSet("kem-actions", flag.ContinueOnError)
	if err := arguments.Parse([]string{path, filepath.Join(t.TempDir(), "old.key")}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), arguments, nil)
	if err := renewCertificateAction(ctx); err == nil ||
		!strings.Contains(err.Error(), "ML-KEM renew requires --out") {
		t.Fatalf("renew action did not select ML-KEM: %v", err)
	}
	if err := rekeyCertificateAction(ctx); err == nil ||
		!strings.Contains(err.Error(), "ML-KEM rekey requires --out-cert and --out-key") {
		t.Fatalf("rekey action did not select ML-KEM: %v", err)
	}
	// KEM revocation uses the account-authenticated ACME command.
	// Without an explicit directory or account it must fail before any request.
	revocation := flag.NewFlagSet("kem-revoke", flag.ContinueOnError)
	revocation.String("cert", path, "")
	revocation.String("reasonCode", "", "")
	if err := revocation.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if err := revokeCertificateAction(cli.NewContext(cli.NewApp(),
		revocation, nil)); err == nil ||
		err.Error() != "ACME revocation requires its account, certificate and online directory" {
		t.Fatalf("revoke action did not select ML-KEM: %v", err)
	}
}
