// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

const mixedPoPKEM = mlkem.Profile(compositekem.MLKEM768X25519)

// Distinct root, intermediate and subject algorithms exercise both
// composite signature checks and the KEM-only leaf during recovery.
func configureMixedPoPIssuer(t *testing.T, cfg *config.Config, dir string) authority.Option {
	t.Helper()
	return configureCompositeTestIssuer(t, cfg, dir, composite.MLDSA65P256)
}

func configureCompositeTestIssuer(t *testing.T, cfg *config.Config, dir string, profile composite.Profile) authority.Option {
	t.Helper()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatalf("password: %v", err)
	}
	t.Cleanup(func() { clear(password) })
	rootKey, err := composite.Generate(composite.MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	defer rootKey.Destroy()
	public, err := rootKey.PublicKey()
	if err != nil {
		t.Fatalf("root public key: %v", err)
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC()
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	rootDER, err := composite.CreateCertificate(ca(1, "mixed root"), nil, public, rootKey, limits)
	if err != nil {
		t.Fatalf("root DER: %v", err)
	}
	root, err := composite.ParseCertificate(rootDER, limits)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	keyPath := filepath.Join(dir, "mixed.key")
	spki, err := localkey.CreateEncrypted(keyPath, profile, password)
	if err != nil {
		t.Fatalf("create encrypted key: %v", err)
	}
	issuer, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		t.Fatalf("open encrypted key: %v", err)
	}
	intermediate, err := composite.CreateCertificateFromIssuer(ca(2, "mixed issuer"), root, issuer.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatalf("intermediate DER: %v", err)
	}
	write := func(name string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatalf("write certificate: %v", err)
		}
		return path
	}
	cfg.Root = []string{write("mixed-root.crt", rootDER)}
	cfg.IntermediateCert = write("mixed-issuer.crt", intermediate)
	cfg.IntermediateKey = keyPath
	cfg.AuthorityConfig.X509Profile, err = profile.Name()
	if err != nil {
		t.Fatalf("issuer profile: %v", err)
	}
	return authority.WithPassword(password)
}
