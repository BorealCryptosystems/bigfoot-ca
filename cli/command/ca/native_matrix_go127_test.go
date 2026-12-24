//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Each row uses a distinct running CA. One case per family is the quick
// path. The full run also crosses every RFC 10073 issuer and subject.
func TestNativeSignatureFamiliesCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		binary = buildCompositeCLI(t, t.TempDir())
	}
	pairs := []string{"id-MLDSA44-Ed25519-SHA512"}
	if os.Getenv("BIGFOOT_FULL_ISSUANCE") == "1" {
		pairs = nil
		for suffix := 37; suffix <= 54; suffix++ {
			p, err := composite.ProfileFromOID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, suffix})
			if err != nil || !p.Available() {
				t.Fatalf("missing composite signature OID %d", suffix)
			}
			name, err := p.Name()
			if err != nil {
				t.Fatal(err)
			}
			pairs = append(pairs, name)
		}
	}
	issuers := append([]string{"RSA", "ECDSA", "Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128f"}, pairs...)
	for row, issuer := range issuers {
		t.Run(issuer, func(t *testing.T) {
			cells := []string{"Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128f", pairs[0]}
			if row == 5 {
				cells = append(cells[:3], pairs...)
			}
			if row > 5 {
				cells = pairs
			}
			ca := newNativeMatrixCA(t, binary, issuer, cells)
			if issuer == "ECDSA" {
				t.Run("protected-unpinned", ca.exerciseExplicitPassword)
			}
			for column, subject := range cells {
				cell := 1 + 6*min(row, 5) + min(column, 3)
				if row > 5 {
					cell = 34
				}
				t.Run(fmt.Sprintf("M%02d/%s", cell, subject), func(t *testing.T) {
					ca.exercise(t, subject)
				})
			}
		})
	}
}

type nativeMatrixCA struct {
	cfg                             *config.Config
	binary, dir, pass, service, url string
	issuer                          []byte
	signer                          gojose.Signer
	database                        atomic.Pointer[db.DB]
	restart                         *softKMSRestart
}

func newNativeMatrixCA(t *testing.T, binary, issuer string, subjects []string) *nativeMatrixCA {
	t.Helper()
	return newNativeCAWithProvider(t, binary, issuer, subjects, "")
}

func newNativeCAWithProvider(t *testing.T, binary, issuer string, subjects []string, provider string) *nativeMatrixCA {
	t.Helper()
	dir := t.TempDir()
	pass := filepath.Join(dir, "password")
	password := []byte(rand.Text())
	defer clear(password)
	if err := os.WriteFile(pass, password, 0600); err != nil {
		t.Fatal(err)
	}
	profile := issuer
	if issuer == "RSA" || issuer == "ECDSA" || issuer == "Ed25519" {
		profile = "classic"
	}
	base := filepath.Join(dir, "authority")
	invoke := runCompositeCLI(t, binary, base)
	args := []string{"init", "--root-x509-profile=classic"}
	if provider != "" {
		args = []string{"init", "--kms=" + provider, "--root-x509-profile=id-MLDSA44-Ed25519-SHA512"}
	}
	if err := invoke(append(args, "--x509-profile="+profile,
		"--deployment-type=standalone", "--name=Issuer", "--dns=127.0.0.1", "--address=127.0.0.1:9000",
		"--acme-address=127.0.0.1:9001", "--acme-public-url=https://127.0.0.1:9001", "--provisioner=test", "--password-file="+pass)...); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfiguration(filepath.Join(base, "config", "ca.json"))
	if err != nil {
		t.Fatal(err)
	}
	if issuer == "RSA" || issuer == "Ed25519" {
		var key crypto.Signer
		if issuer == "RSA" {
			key, err = rsa.GenerateKey(rand.Reader, 3072)
		} else {
			_, key, err = ed25519.GenerateKey(rand.Reader)
		}
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Native root"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		encrypted, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		cfg.IntermediateCert = filepath.Join(dir, "issuer.crt")
		cfg.IntermediateKey = filepath.Join(dir, "issuer.key")
		cfg.Root = []string{cfg.IntermediateCert}
		if err := os.WriteFile(cfg.IntermediateKey, pem.EncodeToMemory(encrypted), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.IntermediateCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	issuerDER := readSLHCLICertificate(t, cfg.IntermediateCert)
	parent, err := composite.ParseMixedCertificate(issuerDER, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	name, err := provisioner.SignatureSubjectName(parent.PublicKey)
	if err != nil || name != issuer {
		t.Fatalf("issuer %s, expected %s", name, issuer)
	}
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(secret) })
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.EdDSA, Key: secret}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "native"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthorityConfig.AuthorityID = "test-" + rand.Text()
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	cfg.AuthorityConfig.Provisioners = provisioner.List{&provisioner.JWK{
		Type: "JWK", Name: "native",
		Key:             &jose.JSONWebKey{Key: public, KeyID: "native", Algorithm: string(jose.EdDSA), Use: "sig"},
		SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: subjects},
	}}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "ca.db")}
	ca := &nativeMatrixCA{cfg: cfg, dir: dir, binary: binary, pass: pass, issuer: issuerDER, signer: signer, service: cfg.Root[0]}
	if cfg.ServiceTLS != nil {
		ca.service = cfg.ServiceTLS.Root
	}
	if provider == "softkms" {
		ca.restart = prepareSoftKMSRestart(t, ca)
	}
	server, _, _ := newSignedACMEServer(t, cfg, password, func(s *httptest.Server) {
		s.TLS.ClientAuth = tls.VerifyClientCertIfGiven
		s.TLS.ClientCAs = x509.NewCertPool()
		roots, err := os.ReadFile(cfg.Root[0])
		if err != nil || !s.TLS.ClientCAs.AppendCertsFromPEM(roots) {
			t.Fatal("missing client trust root")
		}
		handler := s.Config.Handler
		s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a := authority.MustFromContext(r.Context())
			ca.database.Store(a.GetDatabase().(*db.DB))
			handler.ServeHTTP(w, r)
		})
	})
	ca.url = server.URL
	return ca
}

func (ca *nativeMatrixCA) token(t *testing.T, subject, audience string) string {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(jose.Claims{
		ID: rand.Text(), Issuer: "native", Subject: subject, Audience: []string{audience},
		IssuedAt: jose.NewNumericDate(now), NotBefore: jose.NewNumericDate(now.Add(-time.Second)), Expiry: jose.NewNumericDate(now.Add(time.Minute)),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ca.signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	value, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return "--token=" + value
}

func (ca *nativeMatrixCA) exercise(t *testing.T, subject string) [3][]byte {
	t.Helper()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	invoke := runCompositeCLI(t, ca.binary, dir)
	remote := func(action string, args ...string) error {
		opts := []string{action, "--ca-url=" + ca.url, "--root=" + ca.service}
		if action != "revoke" {
			opts = append(opts, "--ca-root="+ca.cfg.Root[0], "--password-file="+ca.pass)
		}
		return invoke(append(opts, args...)...)
	}
	read := func(name string) *x509.Certificate {
		t.Helper()
		encoded, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" || composite.CheckMixedIssuer(block.Bytes, ca.issuer, compositeCLILimits) != nil {
			t.Fatal("invalid leaf or issuer")
		}
		leaf, err := composite.ParseMixedCertificate(block.Bytes, compositeCLILimits)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := provisioner.SignatureSubjectName(leaf.PublicKey)
		if err != nil || actual != subject || len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("incorrect %s leaf identity", name)
		}
		stored, err := ca.database.Load().GetCertificate(leaf.SerialNumber.String())
		if err != nil || !bytes.Equal(stored.Raw, leaf.Raw) {
			t.Fatalf("changed %s DER in bbolt", name)
		}
		return leaf
	}
	kty := subject
	if subject == "Ed25519" {
		kty = "OKP"
	}
	token := ca.token(t, "127.0.0.1", ca.cfg.GetAudiences().Sign[0])
	if err := remote("certificate", "--kty="+kty, token, "127.0.0.1", path("issued"), path("key")); err != nil {
		t.Fatal(err)
	}
	issued := read("issued")
	args := []string{"--authority-id=" + ca.cfg.AuthorityConfig.AuthorityID, "--provisioner-id=" + ca.cfg.AuthorityConfig.Provisioners[0].GetID()}
	if err := remote("renew", append(args, "--out="+path("renewed"), path("issued"), path("key"))...); err != nil {
		t.Fatal(err)
	}
	renewed := read("renewed")
	if !bytes.Equal(issued.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) || !bytes.Equal(issued.RawSubject, renewed.RawSubject) || issued.SerialNumber.Cmp(renewed.SerialNumber) == 0 {
		t.Fatal("incorrect renewal")
	}
	if err := remote("rekey", append(args, "--out-cert="+path("new"), "--out-key="+path("new.key"), path("renewed"), path("key"))...); err != nil {
		t.Fatal(err)
	}
	next := read("new")
	if bytes.Equal(next.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) || !bytes.Equal(next.RawSubject, renewed.RawSubject) || next.SerialNumber.Cmp(renewed.SerialNumber) == 0 {
		t.Fatal("incorrect rekey")
	}
	if prior, ok := renewed.PublicKey.(*composite.PublicKey); ok {
		fresh, ok := next.PublicKey.(*composite.PublicKey)
		if !ok || !fresh.Replaces(prior) {
			t.Fatal("a component was reused")
		}
	}
	serial := issued.SerialNumber.String()
	if err := remote("revoke", ca.token(t, serial, ca.cfg.GetAudiences().Revoke[0]), serial); err != nil {
		t.Fatal(err)
	}
	if revoked, err := ca.database.Load().IsRevoked(serial); err != nil || !revoked {
		t.Fatal("revocation not recorded")
	}
	if err := remote("renew", append(args, "--out="+path("refused"), path("issued"), path("key"))...); err == nil {
		t.Fatal("renewed a revoked leaf")
	}
	if _, err := os.Lstat(path("refused")); !os.IsNotExist(err) {
		t.Fatal("unexpected output after refusal")
	}
	return [3][]byte{issued.Raw, renewed.Raw, next.Raw}
}

func (ca *nativeMatrixCA) exerciseExplicitPassword(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	invoke := runCompositeCLI(t, ca.binary, dir)
	remote := func(action string, args ...string) error {
		return invoke(append([]string{action, "--ca-url=" + ca.url, "--root=" + ca.service, "--password-file=" + ca.pass}, args...)...)
	}
	if err := remote("certificate", "--kty=OKP", ca.token(t, "127.0.0.1", ca.cfg.GetAudiences().Sign[0]), "127.0.0.1", path("issued"), path("key")); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	daemonErr := invoke("rekey", "--daemon", "--ca-url="+ca.url, "--root="+ca.service, "--out-cert="+path("wrong.crt"), "--out-key="+path("wrong.key"), path("issued"), path("key"))
	if !errors.As(daemonErr, &exit) || !bytes.Contains(exit.Stderr, []byte("cannot install and recover a replacement pair")) {
		t.Fatal("daemon did not refuse an unsafe replacement before reading the protected key")
	}
	if err := remote("rekey", "--kty=EC", "--out-cert="+path("wrong.crt"), "--out-key="+path("wrong.key"), path("issued"), path("key")); err == nil {
		t.Fatal("accepted a different classical key profile")
	}
	for _, name := range []string{"wrong.crt", "wrong.key"} {
		if _, err := os.Lstat(path(name)); !os.IsNotExist(err) {
			t.Fatal("unexpected output after profile mismatch")
		}
	}
	if err := remote("rekey", "--out-cert="+path("new"), "--out-key="+path("new.key"), path("issued"), path("key")); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"issued", "key"}, {"new", "new.key"}} {
		data, err := os.ReadFile(path(pair[1]))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" && !x509.IsEncryptedPEMBlock(block) {
			t.Fatal("unprotected subject key")
		}
		matched, err := tlsLoadX509KeyPair("", path(pair[0]), path(pair[1]), ca.pass)
		if err != nil || matched.Leaf == nil {
			t.Fatal("key and certificate do not match")
		}
	}
}
