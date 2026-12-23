//go:build go1.27

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func newCompositeTestPKI(t *testing.T, profile composite.Profile) *PKI {
	t.Helper()
	name, err := profile.Name()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true},
		WithX509Profile(name), WithDNSNames([]string{"127.0.0.1"}),
		WithAddress("127.0.0.1:9000"),
		WithACMEAddress("127.0.0.1:9001"),
		WithACMEPublicURL("https://127.0.0.1:9001"))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	public := filepath.Join(directory, "certs")
	private := filepath.Join(directory, "secrets")
	if err := os.MkdirAll(public, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	p.Root = []string{filepath.Join(public, "root_ca.crt")}
	p.RootKey = []string{filepath.Join(private, "root_ca_key")}
	p.Intermediate = filepath.Join(public, "intermediate_ca.crt")
	p.IntermediateKey = filepath.Join(private, "intermediate_ca_key")
	return p
}

func compositePEM(t *testing.T, encoded []byte) []byte {
	t.Helper()
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid composite certificate PEM")
	}
	return block.Bytes
}

func TestGenerateCompositeHierarchy(t *testing.T) {
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			name, _ := profile.Name()
			if err := capability.CheckX509Profile(name, "softkms"); err == nil {
				t.Fatal("unavailable profile accepted")
			}
			continue
		}
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			p := newCompositeTestPKI(t, profile)
			password := []byte("composite-hierarchy-test-password")
			if err := p.GenerateCompositeHierarchy("test", "test", password, nil); err != nil {
				t.Fatal(err)
			}
			rootDER := compositePEM(t, p.Files[p.Root[0]])
			issuerDER := compositePEM(t, p.Files[p.Intermediate])
			checkPKIValidity(t, rootDER, issuerDER)
			root, err := composite.ValidateTrustAnchor(rootDER, time.Now(), hierarchyDERLimits)
			if err != nil || root.Profile() != profile {
				t.Fatalf("root validation: %v", err)
			}
			issuer, err := composite.ParseCertificate(issuerDER, hierarchyDERLimits)
			if err != nil || issuer.Profile() != profile ||
				issuer.VerifySignature(root.SubjectPublicKey()) != nil {
				t.Fatalf("intermediate validation: %v", err)
			}
			for _, path := range []string{p.RootKey[0], p.IntermediateKey} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.GenerateKeyPairs(password); err != nil {
				t.Fatal(err)
			}
			cfg, err := p.GenerateConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AuthorityConfig.X509Profile != name || cfg.ServiceTLS == nil ||
				cfg.ServiceTLS.Root == p.Root[0] || cfg.Root[0] != p.Root[0] {
				t.Fatal("composite CA or service TLS configuration mismatch")
			}
			serviceDER := compositePEM(t, p.Files[cfg.ServiceTLS.Cert])
			service, err := x509.ParseCertificate(serviceDER)
			if err != nil || service.PublicKeyAlgorithm != x509.Ed25519 ||
				service.VerifyHostname("127.0.0.1") != nil {
				t.Fatalf("service TLS identity: %v", err)
			}
			checkServiceLeaf(t, p, service)
		})
	}
}

func TestImportCompositeRootKeepsOneKey(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	password := []byte("composite-import-test-password")
	source := newCompositeTestPKI(t, profile)
	if err := source.GenerateCompositeHierarchy("source", "source", password, nil); err != nil {
		t.Fatal(err)
	}
	root := compositePEM(t, source.Files[source.Root[0]])
	externalKey := source.RootKey[0]
	p := newCompositeTestPKI(t, profile)
	if err := p.GenerateCompositeHierarchy("test", "test", password,
		&CompositeRootImport{CertificateDER: root, KeyPath: externalKey, Password: password}); err != nil {
		t.Fatal(err)
	}
	if p.RootKey[0] != externalKey || !bytes.Equal(compositePEM(t, p.Files[p.Root[0]]), root) {
		t.Fatal("root import changed key path or certificate")
	}
	if _, err := os.Stat(filepath.Join(GetSecretsPath(), "root_ca_key")); !os.IsNotExist(err) {
		t.Fatalf("root key was copied: %v", err)
	}
	mixed := newCompositeTestPKI(t, composite.MLDSA65P256)
	if err := mixed.GenerateCompositeHierarchy("mixed", "mixed", password,
		&CompositeRootImport{CertificateDER: root, KeyPath: externalKey, Password: password}); err != nil {
		t.Fatal(err)
	}
	issuer, err := composite.ParseCertificate(compositePEM(t, mixed.Files[mixed.Intermediate]), hierarchyDERLimits)
	if err != nil || issuer.Profile() != profile || issuer.SubjectPublicKey().Profile() != composite.MLDSA65P256 ||
		mixed.RootKey[0] != externalKey {
		t.Fatal("imported root profile incorrectly replaced the active issuer profile")
	}
	other := newCompositeTestPKI(t, profile)
	if err := other.GenerateCompositeHierarchy("test", "test", password,
		&CompositeRootImport{CertificateDER: root, KeyPath: externalKey,
			Password: []byte("wrong-password")}); err == nil {
		t.Fatal("wrong imported key password was accepted")
	}
}
