// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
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

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestKEMCertificateInspectionAndVerification(t *testing.T) {
	dir := t.TempDir()
	caFile, leafFile, crlFile := filepath.Join(dir, "root.pem"), filepath.Join(dir, "leaf.pem"), filepath.Join(dir, "crl.der")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	save := func(path string, raw []byte) {
		t.Helper()
		check(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600))
	}
	signer, err := composite.Generate(composite.MLDSA44Ed25519)
	check(err)
	public, err := signer.PublicKey()
	check(err)
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, err := composite.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Profile Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, public, signer, inspectCompositeDERLimits)
	check(err)
	save(caFile, rootDER)
	root, err := x509.ParseCertificate(rootDER)
	check(err)
	crl, err := composite.CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
	}, root, signer, inspectCompositeDERLimits)
	check(err)
	check(os.WriteFile(crlFile, crl, 0600))
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, profile := range compositekem.Profiles() {
		if profile.Available() {
			profiles = append(profiles, mlkem.Profile(profile))
		}
	}
	for i, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			// Encapsulation keys must never be converted into CSR signers.
			app := cli.NewApp()
			app.Commands = []cli.Command{createCommand()}
			app.ExitErrHandler = func(*cli.Context, error) {}
			csrPath := filepath.Join(dir, "forbidden.csr")
			keyPath := filepath.Join(dir, "forbidden.key")
			err := app.Run([]string{"certificate", "create", "--csr", "--kty=" + string(profile), "kem.example", csrPath, keyPath})
			if err == nil || !strings.Contains(err.Error(), "--kty") {
				t.Fatalf("unexpected KEM CSR result: %v", err)
			}
			for _, path := range []string{csrPath, keyPath} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("KEM CSR refusal left an output")
				}
			}
			private, err := mlkem.Generate(profile)
			check(err)
			defer private.Destroy()
			key, err := private.PublicKey()
			check(err)
			der, err := composite.CreateCompositeKEMCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "kem.example"},
				DNSNames: []string{"kem.example"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageKeyEncipherment,
			}, rootDER, key, signer, inspectCompositeDERLimits)
			check(err)
			check(os.WriteFile(leafFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
			leaf, err := x509.ParseCertificate(der)
			check(err)
			chainFile := filepath.Join(t.TempDir(), "chain.pem")
			bundle := flag.NewFlagSet("bundle", flag.ContinueOnError)
			check(bundle.Parse([]string{leafFile, caFile, chainFile}))
			check(bundleAction(cli.NewContext(cli.NewApp(), bundle, nil)))
			bundled, err := os.ReadFile(chainFile)
			check(err)
			want := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
			if !bytes.Equal(bundled, want) {
				t.Fatal("KEM bundle changed the certified DER")
			}
			for _, format := range []string{"json", "text", "pem"} {
				set := flag.NewFlagSet("inspect", flag.ContinueOnError)
				set.String("format", format, "")
				ctx := cli.NewContext(cli.NewApp(), set, nil)
				var out bytes.Buffer
				check(inspectCertificates(ctx, []*x509.Certificate{leaf, root}, &out))
				if format == "pem" {
					if !bytes.Equal(out.Bytes(), want) {
						t.Fatal("inspection changed DER")
					}
				} else if !bytes.Contains(out.Bytes(), []byte(profile)) || !bytes.Contains(out.Bytes(), []byte("id-MLDSA44-Ed25519-SHA512")) {
					t.Fatalf("missing independent subject and signature names in %s", format)
				}
			}
			verify := func(want bool, args ...string) {
				t.Helper()
				app := cli.NewApp()
				app.Commands = []cli.Command{verifyCommand()}
				app.ExitErrHandler = func(*cli.Context, error) {}
				argv := append([]string{"certificate", "verify"}, args...)
				err := app.Run(append(argv, leafFile))
				if (err == nil) != want {
					t.Fatalf("verification success=%v: %v", want, err)
				}
			}
			verify(true, "--roots", caFile, "--host", "kem.example", "--verify-crl", "--crl-file", crlFile)
			verify(false, "--roots", caFile, "--expected-eku=clientAuth")
			verify(false, "--roots", caFile, "--host", "wrong.example")
			verify(false)
			verify(false, "--roots", caFile, "--verify-ocsp")
			verify(false, "--roots", caFile, "--verify-crl", "--crl-file", leafFile)
			changed := bytes.Clone(der)
			changed[len(changed)-1] ^= 1
			check(os.WriteFile(leafFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: changed}), 0600))
			verify(false, "--roots", caFile)
		})
	}
}
