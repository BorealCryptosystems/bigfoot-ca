//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	gojose "github.com/go-jose/go-jose/v4"
)

func TestMixedSigningHierarchyCLI(t *testing.T) {
	binary := buildCompositeCLI(t, t.TempDir())
	const pair = "id-MLDSA44-Ed25519-SHA512"
	for _, tc := range []struct{ root, issuer string }{{"classic", pair}, {pair, "ML-DSA-65"}, {"ML-DSA-65", "classic"}, {"SLH-DSA-SHA2-128f", "classic"}} {
		t.Run(tc.root+"/"+tc.issuer, func(t *testing.T) { exerciseMixedHierarchy(t, binary, tc.root, tc.issuer) })
	}
}

func exerciseMixedHierarchy(t *testing.T, binary, rootProfile, issuerProfile string) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	base := path("ca")
	invoke := runCompositeCLI(t, binary, base)
	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"certificate"}, args...)...)
		cmd.Env = isolatedStepEnvironment(base)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("certificate %s failed: %v", args[0], err)
		}
		return out
	}
	password := []byte(rand.Text())
	defer clear(password)
	if err := os.WriteFile(path("pass"), password, 0600); err != nil {
		t.Fatal(err)
	}
	pass := "--password-file=" + path("pass")
	if err := invoke("init", "--root-x509-profile="+rootProfile, "--x509-profile="+issuerProfile,
		"--deployment-type=standalone", "--name=Hierarchy", "--dns=127.0.0.1", "--address=127.0.0.1:9000",
		"--acme-address=127.0.0.1:9001", "--acme-public-url=https://127.0.0.1:9001", "--provisioner=test", pass); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfiguration(filepath.Join(base, "config", "ca.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := cfg.Root[0]
	issuer := cfg.IntermediateCert
	rootDER := readSLHCLICertificate(t, root)
	issuerDER := readSLHCLICertificate(t, issuer)
	if err := composite.CheckMixedIssuer(issuerDER, rootDER, compositeCLILimits); err != nil {
		t.Fatal(err)
	}
	const subject = "id-MLDSA65-ECDSA-P256-SHA512"
	run("create", "--csr", pass, "--kty="+subject, "127.0.0.1", path("request"), path("key"))
	leaf := run("sign", pass, path("request"), issuer, cfg.IntermediateKey)
	if err := os.WriteFile(path("local"), leaf, 0600); err != nil {
		t.Fatal(err)
	}
	run("bundle", path("local"), issuer, path("bundle"))
	run("inspect", path("bundle"))
	run("verify", "--roots="+root, path("bundle"))
	supplied, err := os.ReadFile(path("bundle"))
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.ReadFile(issuer)
	if err != nil || !bytes.Equal(supplied, append(leaf, parent...)) {
		t.Fatal("certificate bundle changed DER or wire order")
	}
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	cfg.AuthorityConfig.Provisioners = provisioner.List{&provisioner.JWK{
		Type: "JWK", Name: "native",
		Key:             &jose.JSONWebKey{Key: public, KeyID: "native", Algorithm: string(jose.EdDSA), Use: "sig"},
		SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{subject}},
	}}
	cfg.DB = &db.Config{Type: "bbolt", DataSource: path("issuer.db")}
	server, _, _ := newSignedACMEServer(t, cfg, password)
	service := root
	if cfg.ServiceTLS != nil {
		service = cfg.ServiceTLS.Root
	}
	call := func(name string, args ...string) error {
		return invoke(append([]string{name, "--root=" + service, "--ca-url=" + server.URL}, args...)...)
	}
	sum := sha256.Sum256(rootDER)
	for _, fetch := range []struct {
		name     string
		args     []string
		expected []byte
	}{
		{"root", []string{"--fingerprint=" + hex.EncodeToString(sum[:])}, rootDER},
		{"roots", nil, rootDER},
		{"roots", []string{"--pem"}, rootDER},
		{"intermediates", []string{"--ca-root=" + root}, issuerDER},
		{"intermediates", []string{"--pem", "--ca-root=" + root}, issuerDER},
		{"federation", nil, rootDER},
	} {
		target := path(rand.Text())
		if err := call(fetch.name, append(fetch.args, target)...); err != nil {
			t.Fatalf("ca %s failed: %v", fetch.name, err)
		}
		if !bytes.Equal(readSLHCLICertificate(t, target), fetch.expected) {
			t.Fatalf("ca %s changed DER", fetch.name)
		}
	}
	if err := call("intermediates", "--ca-root="+path("local"), path("bad")); err == nil {
		t.Fatal("wrong chain anchor accepted")
	}
	token := func() string {
		t.Helper()
		signing, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.EdDSA, Key: secret}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "native"))
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		payload, err := json.Marshal(jose.Claims{
			ID: rand.Text(), Issuer: "native", Subject: "127.0.0.1", Audience: []string{cfg.GetAudiences().Sign[0]},
			IssuedAt: jose.NewNumericDate(now), NotBefore: jose.NewNumericDate(now.Add(-time.Second)), Expiry: jose.NewNumericDate(now.Add(time.Minute)),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signing.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		ott, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return "--token=" + ott
	}
	native := func(operation string, args ...string) {
		t.Helper()
		if err := call(operation, append([]string{"--ca-root=" + root, pass}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	native("certificate", token(), "--kty="+subject, "127.0.0.1", path("generated"), path("generated.key"))
	native("sign", token(), path("request"), path("issued"))
	native("renew", "--out="+path("renewed"), path("issued"), path("key"))
	native("renew", "--force", path("generated"), path("generated.key"))
	run("verify", "--roots="+root, path("generated"))
	before, _, _, err := compositeInput(path("generated"))
	if err != nil {
		t.Fatal(err)
	}
	if err := call("renew", "--ca-root="+root, pass, "--daemon", "--renew-period=1s", "--exec="+path("missing-reloader"), path("generated"), path("generated.key")); err == nil {
		t.Fatal("daemon failed to report the reload failure")
	}
	after, _, _, err := compositeInput(path("generated"))
	if err != nil || len(after) == 0 || bytes.Equal(before[0], after[0]) {
		t.Fatal("daemon did not install the renewal before the failed reload")
	}
	run("verify", "--roots="+root, path("generated"))
	native("rekey", "--out-cert="+path("replacement"), "--out-key="+path("replacement.key"), path("renewed"), path("key"))
	var previous *composite.Certificate
	for _, name := range []string{"issued", "renewed", "replacement"} {
		run("verify", "--roots="+root, path(name))
		chain, _, selected, err := compositeInput(path(name))
		if err != nil || !selected || len(chain) < 2 || !bytes.Equal(chain[1], issuerDER) {
			t.Fatal("returned issuer DER mismatch")
		}
		der := chain[0]
		leaf, err := composite.ParseCompositeSubject(der, compositeCLILimits)
		if err != nil || composite.CheckMixedIssuer(der, issuerDER, compositeCLILimits) != nil {
			t.Fatal("incorrect issuer")
		}
		if previous != nil {
			if bytes.Equal(previous.SerialDER(), leaf.SerialDER()) {
				t.Fatal("reused serial")
			}
			if name == "renewed" && !bytes.Equal(leaf.SubjectPublicKey().Bytes(), previous.SubjectPublicKey().Bytes()) {
				t.Fatal("renewal changed the key")
			}
			if name == "replacement" && !leaf.SubjectPublicKey().Replaces(previous.SubjectPublicKey()) {
				t.Fatal("rekey retained an old component")
			}
		}
		previous = leaf
	}
}
