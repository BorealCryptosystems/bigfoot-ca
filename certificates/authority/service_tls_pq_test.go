// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestServiceTLSPQIdentities(t *testing.T) {
	mlKey := func() crypto.Signer {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	slhKey := func(mode slhdsa.Mode) crypto.Signer {
		t.Helper()
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		if err != nil {
			t.Fatal(err)
		}
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	mlRoot, mlLeaf := mlKey(), mlKey()
	slhRoot, slhLeaf := slhKey(slhdsa.Pure), slhKey(slhdsa.Pure)
	for _, tc := range []struct {
		name         string
		issuer, leaf crypto.Signer
	}{
		{"ML-DSA", mlRoot, mlLeaf},
		{"SLH-DSA", slhRoot, slhLeaf},
		{"SLH-DSA signed by ML-DSA", mlRoot, slhLeaf},
		{"ML-DSA signed by SLH-DSA", slhRoot, mlLeaf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := serviceTLSAuthority(t, tc.issuer, tc.leaf)
			identity, err := a.GetTLSCertificate()
			if err != nil {
				t.Fatal(err)
			}
			if identity.Leaf == nil || !keyutil.Equal(identity.Leaf.PublicKey, tc.leaf.Public()) ||
				len(identity.Certificate) != 1 || !bytes.Equal(identity.Certificate[0], identity.Leaf.Raw) {
				t.Fatal("service identity did not retain its bound public key and certificate")
			}
			root, err := LoadServiceTLSRoot(a.config.ServiceTLS.Root)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyServiceTLSIdentity(identity, root, []string{"service.example.invalid", "other.example.invalid"}); err == nil {
				t.Fatal("accepted an unbound additional DNS name")
			}
			identity.PrivateKey = tc.issuer
			if err := VerifyServiceTLSIdentity(identity, root, a.config.DNSNames); err == nil {
				t.Fatal("accepted a mismatched service key")
			}
			identity.Leaf.PublicKey = tc.issuer.Public()
			if err := VerifyServiceTLSIdentity(identity, root, a.config.DNSNames); err == nil {
				t.Fatal("accepted a substituted key in cached metadata")
			}
			writeServiceTestKey(t, a.config.ServiceTLS.Key, tc.issuer, a.password)
			if _, err := a.GetTLSCertificate(); err == nil {
				t.Fatal("reloaded a private key belonging to a different certificate")
			}
		})
	}
	t.Run("HashSLH-DSA is not a TLS signature scheme", func(t *testing.T) {
		a := serviceTLSAuthority(t, mlRoot, slhKey(slhdsa.Hash))
		if _, err := loadServiceTLSCertificate(a.config.ServiceTLS, a.password); err == nil {
			t.Fatal("accepted a prehashed service key")
		}
	})
}

func serviceTLSAuthority(t *testing.T, issuer, subject crypto.Signer) *Authority {
	t.Helper()
	now := time.Now().UTC()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "service root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "service.example.invalid"},
		DNSNames:     []string{"service.example.invalid"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Minute * 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var rootDER, leafDER []byte
	var err error
	if _, ok := issuer.Public().(*slhdsa.PublicKey); ok {
		rootDER, err = composite.CreateSLHCertificateFromIssuer(root, nil, issuer.Public(), issuer, issuerDERLimits)
		if err != nil {
			t.Fatal(err)
		}
		leafDER, err = composite.CreateSLHCertificateFromIssuer(leaf, rootDER, subject.Public(), issuer, issuerDERLimits)
	} else {
		rootDER, err = x509.CreateCertificate(rand.Reader, root, root, issuer.Public(), issuer)
		if err != nil {
			t.Fatal(err)
		}
		if key, ok := subject.Public().(*slhdsa.PublicKey); ok {
			leafDER, err = composite.CreateSLHSubjectCertificateFromIssuer(leaf, rootDER, key, issuer, issuerDERLimits)
		} else {
			leafDER, err = x509.CreateCertificate(rand.Reader, leaf, root, subject.Public(), issuer)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeCert := func(name string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(password) })
	settings := &config.ServiceTLSConfig{
		Root: writeCert("root.crt", rootDER),
		Cert: writeCert("leaf.crt", leafDER),
		Key:  filepath.Join(dir, "leaf.key"),
	}
	writeServiceTestKey(t, settings.Key, subject, password)
	return &Authority{
		config: &config.Config{
			AuthorityConfig: &config.AuthConfig{X509Profile: "SLH-DSA-SHA2-128f"},
			ServiceTLS:      settings,
			DNSNames:        leaf.DNSNames,
		},
		password: password,
	}
}

func writeServiceTestKey(t *testing.T, path string, signer crypto.Signer, password []byte) {
	t.Helper()
	block, err := pemutil.Serialize(signer, pemutil.WithPassword(password))
	if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("service key encryption failed: %v", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
}
