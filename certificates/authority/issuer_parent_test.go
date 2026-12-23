// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package authority

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func requireParent(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func parentCATemplate(name string, n int64) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func parentWriteCert(t *testing.T, path string, der []byte) {
	t.Helper()
	requireParent(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
}

func parentServiceIdentity(t *testing.T, dir string, password []byte) *config.ServiceTLSConfig {
	t.Helper()
	service := &config.ServiceTLSConfig{
		Cert: filepath.Join(dir, "service.crt"), Key: filepath.Join(dir, "service.key"), Root: filepath.Join(dir, "service.crt"),
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	requireParent(t, err)
	defer clear(key)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames: []string{"ca.example.invalid"}, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	requireParent(t, err)
	parentWriteCert(t, service.Cert, der)
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(service.Key, 0600))
	requireParent(t, err)
	return service
}

// Exercise the active CA, not only the stand-alone path verifier. The
// configured issuer is the only signing key made available to the service.
func TestMixedIssuerStartupAndCRL(t *testing.T) {
	pair, _ := composite.MLDSA44Ed25519.Name()
	slh := slhdsa.Profiles()[1]
	for _, profile := range []string{pair, "ML-DSA-65", "classic", slh.String()} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			password := []byte(rand.Text())
			defer clear(password)
			rootFile := filepath.Join(dir, "root.crt")
			issuerFile := filepath.Join(dir, "issuer.crt")
			keyFile := filepath.Join(dir, "issuer.key")
			parent := parentCATemplate("root", 1)
			issuer := parentCATemplate("issuer", 2)
			issuer.MaxPathLenZero = true
			issuer.NotAfter = time.Now().Add(12 * time.Hour)
			var rootDER, issuerDER []byte
			var err error
			if profile == pair {
				pub, rootKey, e := ed25519.GenerateKey(rand.Reader)
				requireParent(t, e)
				defer clear(rootKey)
				rootDER, err = x509.CreateCertificate(rand.Reader, parent, parent, pub, rootKey)
				requireParent(t, err)
				spki, e := localkey.CreateEncrypted(keyFile, composite.MLDSA44Ed25519, password)
				requireParent(t, e)
				subject, e := composite.ParseSubjectPublicKeyInfo(spki, issuerDERLimits)
				requireParent(t, e)
				issuerDER, err = composite.CreateCompositeSubjectCertificate(issuer, rootDER, subject.Key(), rootKey, issuerDERLimits)
			} else {
				var signer crypto.Signer
				switch profile {
				case "ML-DSA-65":
					signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
				case "classic":
					_, signer, err = ed25519.GenerateKey(rand.Reader)
				default:
					signer, err = slhdsa.GenerateKey(rand.Reader, slh)
				}
				requireParent(t, err)
				_, err = pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(keyFile, 0600))
				requireParent(t, err)
				if profile == "classic" {
					key, e := mldsa.GenerateKey(mldsa.MLDSA65())
					requireParent(t, e)
					rootDER, err = x509.CreateCertificate(rand.Reader, parent, parent, key.Public(), key)
					requireParent(t, err)
					root, e := x509.ParseCertificate(rootDER)
					requireParent(t, e)
					issuerDER, err = x509.CreateCertificate(rand.Reader, issuer, root, signer.Public(), key)
				} else {
					key, e := composite.Generate(composite.MLDSA44Ed25519)
					requireParent(t, e)
					defer key.Destroy()
					public, e := key.PublicKey()
					requireParent(t, e)
					rootDER, err = composite.CreateCertificate(parent, nil, public, key, issuerDERLimits)
					requireParent(t, err)
					issuerDER, err = composite.CreateMixedCertificate(issuer, rootDER, signer.Public(), key, issuerDERLimits)
				}
			}
			requireParent(t, err)
			parentWriteCert(t, rootFile, rootDER)
			parentWriteCert(t, issuerFile, issuerDER)
			cfg := &config.Config{
				Root: []string{rootFile}, IntermediateCert: issuerFile, IntermediateKey: keyFile,
				Address: "127.0.0.1:0", ACMEAddress: "127.0.0.1:0", ACMEPublicURL: "https://ca.example.invalid:8443",
				DNSNames: []string{"ca.example.invalid"}, AuthorityConfig: &config.AuthConfig{X509Profile: profile},
				DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "authority.db")},
			}
			if profile != "classic" {
				cfg.ServiceTLS = parentServiceIdentity(t, dir, password)
			}
			cfg.Init()
			damaged := bytes.Clone(issuerDER)
			damaged[len(damaged)-1] ^= 1
			parentWriteCert(t, issuerFile, damaged)
			bad := *cfg
			bad.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "invalid.db")}
			if invalid, e := New(&bad, WithPassword(password)); e == nil {
				_ = invalid.Shutdown()
				t.Fatal("altered intermediate accepted")
			}
			parentWriteCert(t, issuerFile, issuerDER)
			active, e := New(cfg, WithPassword(password))
			requireParent(t, e)
			t.Cleanup(func() {
				if active != nil {
					_ = active.Shutdown()
				}
			})
			if profile != "classic" {
				identity, e := active.GetTLSCertificate()
				requireParent(t, e)
				if identity.Leaf.IsCA || identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 {
					t.Fatal("HTTPS identity lacks separation")
				}
			}
			cfg.CRL = &config.CRLConfig{
				Enabled: true, GenerateOnRevoke: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}, IDPurl: "https://ca.example.invalid/crl",
			}
			requireParent(t, active.GenerateCertificateRevocationList())
			store := active.db.(*db.DB)
			first, e := store.GetCRL()
			requireParent(t, e)
			service := active.x509CAService.(*softcas.SoftCAS)
			raw, e := service.KEMIssuerChain()
			requireParent(t, e)
			if len(raw) != 1 || !bytes.Equal(raw[0], issuerDER) {
				t.Fatal("effective issuer mismatch")
			}
			root, e := x509.ParseCertificate(rootDER)
			requireParent(t, e)
			ca, e := x509.ParseCertificate(issuerDER)
			requireParent(t, e)
			anchors := []*x509.Certificate{root}
			profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
				mlkem.Profile(compositekem.MLKEM768X25519), mlkem.Profile(compositekem.MLKEM768P256), mlkem.Profile(compositekem.MLKEM1024P384)}
			var target *x509.Certificate
			for i, p := range profiles {
				t.Run(string(p), func(t *testing.T) {
					key, e := mlkem.Generate(p)
					requireParent(t, e)
					defer key.Destroy()
					public, e := key.PublicKey()
					requireParent(t, e)
					req := &apiv1.CreateKEMCertificateRequest{
						Template: &x509.Certificate{
							SerialNumber: big.NewInt(int64(10 + i)), Subject: pkix.Name{CommonName: "mixed.example.invalid"},
							DNSNames: []string{"mixed.example.invalid"}, KeyUsage: x509.KeyUsageKeyEncipherment,
							CRLDistributionPoints: []string{cfg.CRL.IDPurl},
						}, Subject: public, Lifetime: time.Hour, Limits: issuerDERLimits,
					}
					result, e := service.CreateKEMCertificate(req)
					requireParent(t, e)
					leaf, actual, e := result.Certificate.KEM()
					requireParent(t, e)
					if actual.Profile() != p {
						t.Fatal("subject profile mismatch")
					}
					requireParent(t, composite.VerifyKEMChainWithLeafCRL([]*x509.Certificate{leaf, ca}, anchors, time.Now(), first.DER))
					requireParent(t, store.StoreCertificateChain(nil, leaf, ca))
					target = leaf
				})
			}
			if target == nil {
				t.Fatal("no issued target")
			}
			if profile == pair {
				requireParent(t, active.Shutdown())
				active = nil
				id := sha256.Sum256(issuerDER)
				cfg.AuthorityConfig.RevocationOnlyIssuerSHA256 = hex.EncodeToString(id[:])
				active, err = New(cfg, WithPassword(password))
				requireParent(t, err)
			}
			requireParent(t, active.Revoke(t.Context(), &RevokeOptions{
				Serial: target.SerialNumber.String(), Crt: target, ACME: true, PassiveOnly: true,
			}))
			current, e := active.db.(*db.DB).GetCRL()
			requireParent(t, e)
			status, e := composite.KEMLeafRevocationStatus([]*x509.Certificate{target, ca}, anchors, time.Now(), current.DER)
			requireParent(t, e)
			if current.Number <= first.Number || status != composite.RevocationRevoked {
				t.Fatal("missing CRL progression")
			}
		})
	}
}
