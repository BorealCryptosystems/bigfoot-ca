//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerLocalProfilesBinary(t *testing.T) {
	run := issuerBinaryRunner(t)
	for _, name := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "ML-DSA-44-Ed25519"} {
		t.Run(name, func(t *testing.T) {
			f := issuerLocalProfileFixture(t, name)
			exerciseIssuerLocalFixture(t, f, run)
		})
	}
}

func TestCAKeyInspectionProfilesBinary(t *testing.T) {
	run := keysBinaryRunner(t)
	for _, name := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "ML-DSA-44-Ed25519"} {
		t.Run(name, func(t *testing.T) {
			exerciseCAKeyInspection(t, issuerLocalProfileFixture(t, name), run)
		})
	}
}

func issuerLocalProfileFixture(t *testing.T, name string) issuerLocalFixture {
	t.Helper()
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	at := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "Local root " + name},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
	}
	request := &x509.CertificateRequest{Subject: template.Subject}
	var root, csr []byte
	var prove func([]byte) error
	var err error
	switch name {
	case "ML-DSA-65":
		key, keyErr := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, keyErr)
		root, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		csr, err = x509.CreateCertificateRequest(rand.Reader, request, key)
		prove = func(message []byte) error {
			sig, err := key.Sign(rand.Reader, message, crypto.Hash(0))
			if err != nil {
				return err
			}
			return mldsa.Verify(key.Public().(*mldsa.PublicKey), message, sig, nil)
		}
	case "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f":
		mode := slhdsa.Pure
		if name == "HashSLH-DSA-SHA2-128f" {
			mode = slhdsa.Hash
		}
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		require.NoError(t, err)
		root, err = composite.CreateSLHCertificateFromIssuer(template, nil, key.Public(), key, limits)
		require.NoError(t, err)
		csr, err = composite.CreateSLHCertificateRequest(request, key, limits)
		require.NoError(t, err)
		prove = func(message []byte) error {
			sig, err := key.SignMessage(rand.Reader, message)
			if err != nil {
				return err
			}
			return slhdsa.Verify(key.PublicKey(), profile, message, sig)
		}
	case "ML-DSA-44-Ed25519":
		key, err := composite.Generate(composite.MLDSA44Ed25519)
		require.NoError(t, err)
		public, err := key.PublicKey()
		require.NoError(t, err)
		root, err = composite.CreateCertificate(template, nil, public, key, limits)
		require.NoError(t, err)
		csr, err = composite.CreateCertificateRequest(request, key, limits)
		require.NoError(t, err)
		prove = func(message []byte) error {
			sig, err := key.Sign(message, nil)
			if err != nil {
				return err
			}
			return composite.Verify(public, message, sig, nil)
		}
	default:
		t.Fatal("unknown test profile")
	}
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(root)
	require.NoError(t, err)
	f := issuerLocalFixture{dir: filepath.Join(t.TempDir(), "registry"), anchor: root, issuer: root, csr: csr, generation: uuid.New()}
	site, err := registry.Begin(f.dir, registry.Bolt, sha256.Sum256([]byte(name)), sha256.Sum256(root))
	require.NoError(t, err)
	f.cfg, err = registry.Resume(f.dir, site, csr, func(actual registry.Site, spki, challenge []byte) error {
		if actual != site || !bytes.Equal(spki, cert.RawSubjectPublicKeyInfo) {
			return registry.ErrInvalid
		}
		return prove(challenge)
	})
	require.NoError(t, err)
	f.config = filepath.Join(t.TempDir(), "pinned.json")
	raw, err := json.Marshal(f.cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.config, raw, 0600))
	s, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	_, err = s.EnrollCSR(registry.Enrollment{
		ID: site.Attempt, Generation: f.generation, KeyRef: site.KeyPlan,
		SubjectDER: cert.RawSubject, SPKI: cert.RawSubjectPublicKeyInfo,
	}, nil)
	require.NoError(t, errors.Join(err, s.Close()))
	f.anchorFile = f.write(t, root)
	f.chainFile = f.anchorFile
	return f
}
