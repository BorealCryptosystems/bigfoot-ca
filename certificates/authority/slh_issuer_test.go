// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestLoadSLHIssuerBindsEncryptedKeyAndRoot(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	rootDER, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(1, "SLH root"), nil, rootKey.PublicKey(), rootKey,
		issuerDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(
		caTemplate(2, "SLH issuer"), rootDER, issuerKey.PublicKey(), rootKey,
		issuerDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "root.crt")
	issuerPath := filepath.Join(directory, "issuer.crt")
	keyPath := filepath.Join(directory, "issuer.key")
	writeCertificate := func(path string, der []byte) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCertificate(rootPath, rootDER)
	writeCertificate(issuerPath, issuerDER)
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	block, err := pemutil.Serialize(issuerKey, pemutil.WithPassword(password))
	if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("SLH issuer key encryption failed: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := softkms.New(context.Background(), kmsapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	authority := &Authority{
		config: &config.Config{
			Root:             []string{rootPath},
			IntermediateCert: issuerPath,
			IntermediateKey:  keyPath,
		},
		keyManager: manager,
		password:   password,
	}
	chain, signer, err := authority.loadSLHIssuer(profile.String())
	if err != nil || signer == nil || len(chain) != 1 ||
		!bytes.Equal(chain[0].RawDER(), issuerDER) {
		t.Fatalf("SLH issuer binding failed: %v", err)
	}
	otherProfile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authority.loadSLHIssuer(otherProfile.String()); err == nil {
		t.Fatal("wrong configured SLH profile accepted")
	}
	wrongPassword := make([]byte, len(password))
	if _, err := rand.Read(wrongPassword); err != nil {
		t.Fatal(err)
	}
	defer clear(wrongPassword)
	authority.password = wrongPassword
	if _, _, err := authority.loadSLHIssuer(profile.String()); err == nil {
		t.Fatal("wrong SLH issuer password accepted")
	}
	authority.password = password
	authority.config.Root = []string{issuerPath}
	if _, _, err := authority.loadSLHIssuer(profile.String()); err == nil {
		t.Fatal("non-root SLH certificate accepted as anchor")
	}
	authority.config.Root = []string{rootPath}
	servicePublic, serviceKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serviceTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "ca.example.invalid"},
		DNSNames:              []string{"ca.example.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	serviceDER, err := x509.CreateCertificate(rand.Reader, serviceTemplate,
		serviceTemplate, servicePublic, serviceKey)
	if err != nil {
		t.Fatal(err)
	}
	serviceCertPath := filepath.Join(directory, "service.crt")
	serviceKeyPath := filepath.Join(directory, "service.key")
	writeCertificate(serviceCertPath, serviceDER)
	serviceBlock, err := pemutil.Serialize(serviceKey, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serviceKeyPath,
		pem.EncodeToMemory(serviceBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	startupConfig := &config.Config{
		Root:             []string{rootPath},
		IntermediateCert: issuerPath,
		IntermediateKey:  keyPath,
		Address:          "127.0.0.1:0",
		ACMEAddress:      "127.0.0.1:0",
		ACMEPublicURL:    "https://ca.example.invalid:8443",
		DNSNames:         []string{"ca.example.invalid"},
		AuthorityConfig:  &config.AuthConfig{X509Profile: profile.String()},
		ServiceTLS: &config.ServiceTLSConfig{
			Cert: serviceCertPath,
			Key:  serviceKeyPath,
			Root: serviceCertPath,
		},
		DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(directory, "ca.db")},
	}
	startupConfig.Init()
	started, err := New(startupConfig, WithPassword(password))
	if err != nil {
		t.Fatalf("SLH authority startup failed: %v", err)
	}
	t.Cleanup(func() { _ = started.Shutdown() })
	if _, ok := started.x509CAService.(casapi.SLHCertificateAuthorityService); !ok {
		t.Fatal("started authority did not select SLH issuer service")
	}
	identity, err := started.GetTLSCertificate()
	if err != nil || identity.Leaf == nil ||
		identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 ||
		bytes.Equal(identity.Leaf.Raw, issuerDER) {
		t.Fatalf("SLH issuer replaced service TLS identity: %v", err)
	}
}
