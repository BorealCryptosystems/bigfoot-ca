//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

type mixedKEMHierarchy struct{ root, issuer string }

func buildHierarchyCLI(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "bigfoot")
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}
		build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/bigfoot")
		build.Dir = filepath.Join("..", "..")
		if err := build.Run(); err != nil {
			t.Fatal(err)
		}
	}
	return binary
}

func TestMixedHierarchyKEMLifecycle(t *testing.T) {
	binary := buildHierarchyCLI(t)
	const pair = "id-MLDSA44-Ed25519-SHA512"
	for _, tc := range []mixedKEMHierarchy{{"classic", pair}, {pair, "ML-DSA-65"}, {"ML-DSA-65", "classic"}} {
		t.Run(tc.root+"/"+tc.issuer, func(t *testing.T) { testKEMWithHierarchy(t, binary, nil, 0, &tc) })
	}
}

func (h *mixedKEMHierarchy) initialize(t *testing.T, binary, dir string) (*config.Config, authority.Option) {
	t.Helper()
	base := filepath.Join(dir, "authority")
	t.Setenv("BIGFOOTPATH", base)
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	path := filepath.Join(dir, "authority.pass")
	if err := os.WriteFile(path, pass, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "ca", "init", "--name=Hierarchy", "--dns=127.0.0.1",
		"--deployment-type=standalone", "--address=127.0.0.1:9000", "--acme-address=127.0.0.1:9001",
		"--acme-public-url=https://127.0.0.1:9001", "--provisioner=test-jwk", "--password-file="+path,
		"--root-x509-profile="+h.root, "--x509-profile="+h.issuer)
	if err := cmd.Run(); err != nil {
		t.Fatalf("ca init failed: %v", err)
	}
	cfg, err := config.LoadConfiguration(filepath.Join(base, "config", "ca.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthorityConfig.X509Profile != h.issuer {
		t.Fatal("wrong intermediate profile")
	}
	cfg.AuthorityConfig.Provisioners = nil
	return cfg, authority.WithPassword(pass)
}

func verifyHierarchyLifecycle(t *testing.T, cfg *config.Config, cert, key string, profile mlkem.Profile) {
	t.Helper()
	roots, err := readKEMCertificateBundle(cfg.Root[0])
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := readKEMCertificateBundle(cfg.IntermediateCert)
	if err != nil {
		t.Fatal(err)
	}
	var previous *x509.Certificate
	for _, suffix := range []string{"", ".renew", ".rekey"} {
		chain, err := readKEMCertificateBundle(cert + suffix)
		if err != nil || len(chain) < 2 || !bytes.Equal(issuers[0].Raw, chain[1].Raw) || composite.VerifyKEMChain(chain, roots, time.Now()) != nil {
			t.Fatal("KEM path or issuer mismatch")
		}
		if suffix == ".rekey" {
			key += ".rekey"
		}
		verifyKEMSubjectKey(t, key, profile, chain[0])
		if previous != nil && (bytes.Equal(previous.RawSubjectPublicKeyInfo, chain[0].RawSubjectPublicKeyInfo) != (suffix == ".renew") ||
			!bytes.Equal(previous.RawSubject, chain[0].RawSubject) || previous.SerialNumber.Cmp(chain[0].SerialNumber) == 0) {
			t.Fatal("invalid replacement identity, serial or key")
		}
		previous = chain[0]
	}
}
