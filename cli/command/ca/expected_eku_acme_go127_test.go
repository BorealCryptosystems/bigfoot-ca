//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestExpectedEKUACME(t *testing.T) {
	const compositeName = "id-MLDSA65-ECDSA-P256-SHA512"
	subjects := []struct{ profile, kty string }{
		{"Ed25519", "OKP"},
		{"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f"},
		{compositeName, compositeName},
		{"RSA", "RSA"},
		{"ECDSA", "EC"},
		{"ML-DSA-65", "ML-DSA-65"},
		{"HashSLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f"},
	}
	for _, issuer := range []string{"Composite", "Ed25519", "RSA-3072", "ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128f"} {
		for _, tc := range []struct {
			label  string
			names  []string
			want   []x509.ExtKeyUsage
			reject string
		}{
			{"client", []string{"clientAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, "serverAuth"},
			{"server", []string{"serverAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, "clientAuth"},
			{"both", []string{"clientAuth", "serverAuth"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, "codeSigning"},
		} {
			t.Run(issuer+"/"+tc.label, func(t *testing.T) {
				configure := func(cfg *config.Config) {
					templates, err := json.Marshal(tc.names)
					if err != nil {
						t.Fatal(err)
					}
					ac := cfg.AuthorityConfig.Provisioners[0].(*provisioner.ACME)
					ac.SignaturePolicy.AllowedProfiles = nil
					for _, subject := range subjects {
						ac.SignaturePolicy.AllowedProfiles = append(ac.SignaturePolicy.AllowedProfiles, subject.profile)
					}
					ac.Options = &provisioner.Options{X509: &provisioner.X509Options{Template: `{"subject": {{ toJson .Subject }}, "sans": {{ toJson .SANs }}, "keyUsage":["digitalSignature"],"extKeyUsage":` + string(templates) + "}"}}
				}
				exerciseCLIWithOptions(t, issuer == "Ed25519", configure, func(_ *config.Config, run func(string, ...string) error, dir, issuerPath string, orders *atomic.Int32) {
					readPEM := func(t *testing.T, path string) []byte {
						t.Helper()
						b, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						block, _ := pem.Decode(b)
						if block == nil {
							t.Fatal("missing PEM block")
						}
						return block.Bytes
					}
					root := readPEM(t, issuerPath)
					limits := compositeCLILimits
					readLeaf := func(t *testing.T, path string) *x509.Certificate {
						t.Helper()
						der := readPEM(t, path)
						leaf, err := composite.ParseMixedCertificate(der, limits)
						if err != nil || composite.CheckMixedIssuer(der, root, limits) != nil || !slices.Equal(leaf.ExtKeyUsage, tc.want) || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
							t.Fatalf("wrong issuer or usage for %s", tc.label)
						}
						return leaf
					}
					password := []byte(rand.Text())
					defer clear(password)
					pass := filepath.Join(dir, "leaf.pass")
					if err := os.WriteFile(pass, password, 0600); err != nil {
						t.Fatal(err)
					}
					var flags []string
					for _, name := range tc.names {
						flags = append(flags, "--expected-eku="+name)
					}
					for _, subject := range subjects {
						t.Run(subject.profile, func(t *testing.T) {
							base := filepath.Join(dir, subject.profile)
							keyPath := base + ".key"
							certPath := base + ".crt"
							if err := run("certificate", append(slices.Clone(flags), "--kty="+subject.kty, "--password-file="+pass, "127.0.0.1", certPath, keyPath)...); err != nil {
								t.Fatal(err)
							}
							leaf := readLeaf(t, certPath)
							actual, err := provisioner.SignatureSubjectName(leaf.PublicKey)
							if err != nil || actual != subject.profile {
								t.Fatal("incorrect subject key profile")
							}
							req := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
							var raw []byte
							if subject.profile == compositeName {
								key, err := localkey.OpenEncrypted(keyPath, composite.MLDSA65P256, leaf.RawSubjectPublicKeyInfo, password)
								if err != nil {
									t.Fatal(err)
								}
								raw, err = key.CreateCertificateRequest(req, limits)
								if err != nil {
									t.Fatal(err)
								}
							} else {
								keyPEM, err := os.ReadFile(keyPath)
								if err != nil {
									t.Fatal(err)
								}
								key, err := pemutil.ParseKey(keyPEM, pemutil.WithPassword(password))
								if err != nil {
									t.Fatal(err)
								}
								if slh, ok := key.(*slhdsa.PrivateKey); ok {
									raw, err = composite.CreateSLHCertificateRequest(req, slh, limits)
								} else {
									raw, err = x509.CreateCertificateRequest(rand.Reader, req, key)
								}
								if err != nil {
									t.Fatal(err)
								}
							}
							csr := base + ".csr"
							if err := os.WriteFile(csr, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw}), 0600); err != nil {
								t.Fatal(err)
							}
							if err := run("sign", append(slices.Clone(flags), csr, base+".signed")...); err != nil {
								t.Fatal(err)
							}
							signed := readLeaf(t, base+".signed")
							if !bytes.Equal(signed.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) || signed.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
								t.Fatal("wrong SPKI or reused serial")
							}
							for _, action := range []string{"certificate", "sign"} {
								target := base + "." + action + ".rejected"
								before := orders.Load()
								args := []string{"--expected-eku=" + tc.reject}
								if action == "sign" {
									args = append(args, csr, target)
								} else {
									args = append(args, "--kty="+subject.kty, "--password-file="+pass, "127.0.0.1", target, target+".key")
								}
								if err := run(action, args...); err == nil {
									t.Fatal("incompatible usage accepted")
								}
								if orders.Load() != before+1 {
									t.Fatal("expected exactly one order")
								}
								if _, err := os.Lstat(target); !os.IsNotExist(err) {
									t.Fatal("invalid certificate installed")
								}
								protected := []string{target + ".order"}
								if action == "certificate" {
									protected = append(protected, target+".key")
								}
								for _, path := range protected {
									if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
										t.Fatal("missing or unprotected recovery material")
									}
								}
								if err := run(action, args...); err == nil || orders.Load() != before+1 {
									t.Fatal("repeated order after failed validation")
								}
							}
						})
					}
				}, nil, issuer)
			})
		}
	}
}

// Keep HTTPS service credentials independent of the certificate issuer.
func makeUsageIssuer(t *testing.T, name string, template *x509.Certificate, password []byte, write func(string, []byte) string) (string, []byte, string) {
	t.Helper()
	var signer crypto.Signer
	var err error
	profile := name
	switch name {
	case "RSA-3072":
		profile = "classic"
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ECDSA-P256":
		profile = "classic"
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ML-DSA-44":
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "SLH-DSA-SHA2-128f":
		p, e := slhSubjectProfile(name)
		if e != nil {
			t.Fatal(e)
		}
		signer, err = slhdsa.GenerateKey(rand.Reader, p)
	default:
		t.Fatal("unknown signing issuer")
	}
	if err != nil {
		t.Fatal(err)
	}
	var der []byte
	if _, ok := signer.(*slhdsa.PrivateKey); ok {
		der, err = composite.CreateSLHCertificateFromIssuer(template, nil, signer.Public(), signer, utils.SLHDERLimits(1<<20))
	} else {
		der, err = x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	}
	if err != nil {
		t.Fatal(err)
	}
	block, err := pemutil.Serialize(signer, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	return profile, der, write("selected.key", pem.EncodeToMemory(block))
}
