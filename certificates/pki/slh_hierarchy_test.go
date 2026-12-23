// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func newSLHTestPKI(t *testing.T, profile slhdsa.Profile) *PKI {
	t.Helper()
	p, err := New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true},
		WithX509Profile(profile.String()),
		WithDNSNames([]string{"127.0.0.1"}),
		WithAddress("127.0.0.1:9000"),
		WithACMEAddress("127.0.0.1:9001"),
		WithACMEPublicURL("https://127.0.0.1:9001"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	public := filepath.Join(directory, "certs")
	private := filepath.Join(directory, "secrets")
	if err := os.MkdirAll(public, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	p.Root = []string{filepath.Join(public, "root_ca.crt")}
	p.RootKey = []string{filepath.Join(private, "root_ca_key")}
	p.Intermediate = filepath.Join(public, "intermediate_ca.crt")
	p.IntermediateKey = filepath.Join(private, "intermediate_ca_key")
	p.config = filepath.Join(directory, "config", "ca.json")
	p.defaults = filepath.Join(directory, "config", "defaults.json")
	p.profileDefaults = filepath.Join(directory, "config", "profile-defaults.json")
	p.Defaults.CaConfig = p.config
	return p
}

func slhTestPassword(t *testing.T) []byte {
	t.Helper()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(password) })
	return password
}

func assertSLHTestOutputsConfined(t *testing.T, p *PKI) {
	t.Helper()
	base := filepath.Dir(filepath.Dir(p.Intermediate))
	paths := []string{
		p.Root[0], p.Intermediate, p.IntermediateKey,
		p.config, p.defaults, p.profileDefaults,
	}
	if p.serviceTLS != nil {
		paths = append(paths, p.serviceTLS.Cert,
			p.serviceTLS.Key, p.serviceTLS.Root)
	}
	for path := range p.Files {
		paths = append(paths, path)
	}
	for _, path := range paths {
		relative, err := filepath.Rel(base, path)
		if err != nil || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			t.Fatalf("SLH test output outside temporary PKI: %q", path)
		}
	}
}

func slhCertificatePEM(t *testing.T, encoded []byte) []byte {
	t.Helper()
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid SLH certificate PEM")
	}
	return block.Bytes
}

func TestGenerateSLHHierarchy(t *testing.T) {
	for _, selection := range []struct {
		set  slhdsa.ParameterSet
		mode slhdsa.Mode
	}{
		{slhdsa.SHA2_128s, slhdsa.Pure},
		{slhdsa.SHA2_256f, slhdsa.Hash},
	} {
		profile, err := slhdsa.ProfileFor(selection.set, selection.mode)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(profile.String(), func(t *testing.T) {
			p := newSLHTestPKI(t, profile)
			password := slhTestPassword(t)
			if err := p.GenerateSLHHierarchy("test", "test", password, nil); err != nil {
				t.Fatal(err)
			}
			assertSLHTestOutputsConfined(t, p)
			rootDER := slhCertificatePEM(t, p.Files[p.Root[0]])
			issuerDER := slhCertificatePEM(t, p.Files[p.Intermediate])
			options := composite.ChainOptions{
				Time:            time.Now(),
				DERLimits:       hierarchyDERLimits,
				MaxCertificates: 2,
				MaxCRLs:         1,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			if _, err := composite.VerifySLHIssuerChain(rootDER,
				[][]byte{issuerDER}, options); err != nil {
				t.Fatalf("SLH hierarchy is invalid: %v", err)
			}
			for _, path := range []string{p.RootKey[0], p.IntermediateKey} {
				block, rest := pem.Decode(p.Files[path])
				if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
					len(bytes.TrimSpace(rest)) != 0 {
					t.Fatalf("key %s was not encrypted", path)
				}
			}
			if err := p.GenerateKeyPairs(password); err != nil {
				t.Fatal(err)
			}
			cfg, err := p.GenerateConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AuthorityConfig.X509Profile != profile.String() ||
				cfg.ServiceTLS == nil || cfg.ServiceTLS.Root == p.Root[0] {
				t.Fatal("SLH profile or separate service TLS is missing")
			}
			serviceDER := slhCertificatePEM(t, p.Files[cfg.ServiceTLS.Cert])
			service, err := x509.ParseCertificate(serviceDER)
			if err != nil || service.PublicKeyAlgorithm != x509.Ed25519 ||
				service.IsCA || !service.BasicConstraintsValid || service.KeyUsage != x509.KeyUsageDigitalSignature ||
				len(service.ExtKeyUsage) != 1 || service.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
				service.VerifyHostname("127.0.0.1") != nil {
				t.Fatalf("service TLS identity: %v", err)
			}
		})
	}
}

func TestImportSLHRootKeepsOriginalKey(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	password := slhTestPassword(t)
	source := newSLHTestPKI(t, profile)
	if err := source.GenerateSLHHierarchy("source", "source", password, nil); err != nil {
		t.Fatal(err)
	}
	assertSLHTestOutputsConfined(t, source)
	rootDER := slhCertificatePEM(t, source.Files[source.Root[0]])
	if err := os.WriteFile(source.RootKey[0],
		source.Files[source.RootKey[0]], 0o600); err != nil {
		t.Fatal(err)
	}
	imported := newSLHTestPKI(t, profile)
	if err := imported.GenerateSLHHierarchy("test", "test", password,
		&SLHRootImport{
			CertificateDER: rootDER,
			KeyPath:        source.RootKey[0],
			Password:       password,
		}); err != nil {
		t.Fatal(err)
	}
	assertSLHTestOutputsConfined(t, imported)
	if imported.RootKey[0] != source.RootKey[0] ||
		len(imported.Files[source.RootKey[0]]) != 0 ||
		!bytes.Equal(rootDER, slhCertificatePEM(t, imported.Files[imported.Root[0]])) {
		t.Fatal("imported root key was copied or certificate changed")
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(slhCertificatePEM(t, imported.Files[imported.Intermediate]))
	if err != nil || issuer.NotBefore.Before(root.NotBefore) || issuer.NotAfter.After(root.NotAfter) {
		t.Fatalf("SLH intermediate validity outside the imported root: %v", err)
	}
	wrong := newSLHTestPKI(t, profile)
	wrongPassword := slhTestPassword(t)
	if err := wrong.GenerateSLHHierarchy("test", "test", password,
		&SLHRootImport{
			CertificateDER: rootDER,
			KeyPath:        source.RootKey[0],
			Password:       wrongPassword,
		}); err == nil {
		t.Fatal("wrong imported root password accepted")
	}
	collision := newSLHTestPKI(t, profile)
	collision.IntermediateKey = source.RootKey[0]
	if err := collision.GenerateSLHHierarchy("test", "test", password,
		&SLHRootImport{
			CertificateDER: rootDER,
			KeyPath:        source.RootKey[0],
			Password:       password,
		}); err == nil {
		t.Fatal("imported root key collided with intermediate output")
	}
	generatedCollision := newSLHTestPKI(t, profile)
	generatedCollision.IntermediateKey = generatedCollision.RootKey[0]
	if err := generatedCollision.GenerateSLHHierarchy("test", "test",
		password, nil); err == nil {
		t.Fatal("generated root key collided with intermediate output")
	}
}
