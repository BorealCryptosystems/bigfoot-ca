// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestMixedCertificateCommands(t *testing.T) {
	for _, kind := range []string{"Ed25519", "ML-DSA", "SLH-DSA"} {
		for _, combined := range []bool{true, false} {
			name := kind + "/composite-issuer"
			if !combined {
				name = kind + "/composite-subject"
			}
			t.Run(name, func(t *testing.T) {
				check := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				folder := t.TempDir()
				write := func(name string, data []byte) string {
					t.Helper()
					path := filepath.Join(folder, name)
					check(os.WriteFile(path, data, 0600))
					return path
				}
				keyPath := filepath.Join(folder, "signing.pem")
				seed := make([]byte, 32)
				_, err := rand.Read(seed)
				check(err)
				password := hex.AppendEncode(nil, seed)
				clear(seed)
				defer clear(password)
				passFile := write("password", password)
				now := time.Now().UTC().Truncate(time.Second)
				rootTpl := &x509.Certificate{
					SerialNumber:          big.NewInt(1),
					Subject:               pkix.Name{CommonName: "Signing authority"},
					NotBefore:             now.Add(-time.Hour),
					NotAfter:              now.Add(48 * time.Hour),
					BasicConstraintsValid: true,
					IsCA:                  true,
					KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				}
				reqTpl := &x509.CertificateRequest{
					Subject:  pkix.Name{CommonName: "mixed.example"},
					DNSNames: []string{"mixed.example"},
				}
				var single crypto.Signer
				switch kind {
				case "Ed25519":
					_, single, err = ed25519.GenerateKey(rand.Reader)
				case "ML-DSA":
					single, err = mldsa.GenerateKey(mldsa.MLDSA44())
				case "SLH-DSA":
					p, e := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
					check(e)
					single, err = slhdsa.GenerateKey(rand.Reader, p)
				}
				check(err)
				var root, csr []byte
				limits := inspectCompositeDERLimits
				if combined {
					spki, e := localkey.CreateEncrypted(keyPath, composite.MLDSA44Ed25519, password)
					check(e)
					signer, e := localkey.OpenEncrypted(keyPath, composite.MLDSA44Ed25519, spki, password)
					check(e)
					root, err = signer.CreateCertificate(rootTpl, nil, signer.PublicKey(), limits)
					check(err)
					if kind == "SLH-DSA" {
						csr, err = composite.CreateSLHCertificateRequest(reqTpl, single, limits)
					} else {
						csr, err = x509.CreateCertificateRequest(rand.Reader, reqTpl, single)
					}
					check(err)
				} else {
					block, e := pemutil.Serialize(single, pemutil.WithPKCS8(true), pemutil.WithPassword(password))
					check(e)
					if block.Type != "ENCRYPTED PRIVATE KEY" {
						t.Fatal("expected encrypted PKCS#8")
					}
					write("signing.pem", pem.EncodeToMemory(block))
					if kind == "SLH-DSA" {
						root, err = composite.CreateSLHCertificateFromIssuer(rootTpl, nil, single.Public(), single, limits)
					} else {
						root, err = x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, single.Public(), single)
					}
					check(err)
					subject, e := composite.Generate(composite.MLDSA44Ed25519)
					check(e)
					defer subject.Destroy()
					csr, err = composite.CreateCertificateRequest(reqTpl, subject, limits)
					check(err)
				}
				issuerFile := write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
				reqFile := write("req.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
				var out bytes.Buffer
				app := cli.NewApp()
				app.Writer = &out
				set := flag.NewFlagSet("sign", flag.ContinueOnError)
				set.String("profile", "leaf", "")
				set.String("password-file", passFile, "")
				check(set.Parse([]string{reqFile, issuerFile, keyPath}))
				ctx := cli.NewContext(app, set, nil)
				check(signAction(ctx))
				leaf, rest := pem.Decode(out.Bytes())
				if leaf == nil || len(rest) != 0 || leaf.Type != "CERTIFICATE" {
					t.Fatal("expected one certificate")
				}
				check(composite.CheckMixedIssuer(leaf.Bytes, root, limits))
				parsed, err := x509.ParseCertificate(leaf.Bytes)
				check(err)
				leafFile := write("leaf.pem", out.Bytes())
				if kind == "SLH-DSA" {
					short := int64(out.Len() - 1)
					for _, bounds := range [][2]int64{{short, 1 << 20}, {1 << 20, short}} {
						if _, e := readCertificateInputWithSLHLimit(leafFile, bounds[0], bounds[1]); e == nil {
							t.Fatal("mixed certificate bypassed a configured ceiling")
						}
					}
				}
				bundle := filepath.Join(folder, "chain.pem")
				b := flag.NewFlagSet("bundle", flag.ContinueOnError)
				check(b.Parse([]string{leafFile, issuerFile, bundle}))
				check(bundleAction(cli.NewContext(app, b, nil)))
				v := flag.NewFlagSet("verify", flag.ContinueOnError)
				v.String("roots", issuerFile, "")
				v.String("host", "mixed.example", "")
				check(v.Parse([]string{bundle}))
				verifyCtx := cli.NewContext(app, v, nil)
				check(verifyAction(verifyCtx))
				check(verifyCtx.Set("host", "other.example"))
				if verifyAction(verifyCtx) == nil {
					t.Fatal("accepted incorrect hostname")
				}
				profileName, e := composite.MLDSA44Ed25519.Name()
				check(e)
				for _, format := range []string{"json", "text", "pem"} {
					inspect := flag.NewFlagSet("inspect", flag.ContinueOnError)
					inspect.String("format", format, "")
					out.Reset()
					check(inspectCertificates(cli.NewContext(app, inspect, nil), []*x509.Certificate{parsed}, &out))
					switch format {
					case "json":
						var result compositeInspection
						check(json.Unmarshal(out.Bytes(), &result))
						if (result.SignatureAlgorithm.Name == profileName) != combined ||
							(result.SubjectKeyInfo.KeyAlgorithm.Name == profileName) == combined ||
							result.SubjectKeyInfo.KeyAlgorithm.OID == result.SignatureAlgorithm.OID {
							t.Fatal("issuer and subject algorithms were not distinguished")
						}
					case "text":
						if bytes.Count(out.Bytes(), []byte(profileName)) != 1 {
							t.Fatal("incorrect text algorithms")
						}
					case "pem":
						block, _ := pem.Decode(out.Bytes())
						if block == nil || !bytes.Equal(block.Bytes, leaf.Bytes) {
							t.Fatal("changed PEM certificate")
						}
					}
				}
				out.Reset()
				csr[len(csr)-1] ^= 1
				write("req.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
				if signAction(ctx) == nil || out.Len() > 0 {
					t.Fatal("accepted damaged CSR signature")
				}
			})
		}
	}
}
