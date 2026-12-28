// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
)

func TestRoutedSLHSignCompositeIssuer(t *testing.T) {
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		require.NoError(t, err)
		t.Run(name, func(t *testing.T) {
			requireCompositeTestProfile(t, profile)
			exerciseSLHSignReferences(t, "", profile)
		})
	}
}

func TestRoutedSLHCLISignCompositeIssuer(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		require.NoError(t, err)
		t.Run(name, func(t *testing.T) {
			requireCompositeTestProfile(t, profile)
			exerciseSLHSignReferences(t, binary, profile)
		})
	}
}

func requireCompositeTestProfile(t *testing.T, profile composite.Profile) {
	t.Helper()
	if !profile.Available() {
		if os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" {
			t.Fatal("required composite profile is unavailable")
		}
		t.Skip("this build lacks the OpenSSL provider; qualify this profile on the OpenSSL integration runner")
	}
}

func TestRoutedSLHCompositeIssuerRefusals(t *testing.T) {
	exerciseSLHSignRefusals(t, composite.MLDSA44Ed25519)
}

// A real composite intermediate is certified by a distinct offline ECDSA root.
// The online catalog receives only the encrypted, indivisible composite key.
func makeCompositeTransitionIssuer(t *testing.T, name, addr string, profile composite.Profile) transitionIssuer {
	t.Helper()
	issuer, _, _ := makeCompositeIssuerMaterial(t, name, addr, profile)
	return issuer
}

func makeCompositeIssuerMaterial(t *testing.T, name, addr string, profile composite.Profile) (transitionIssuer, string, []byte) {
	t.Helper()
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	now := time.Now().UTC().Truncate(time.Second)
	parent := transitionKey(t, false)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " offline root"},
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, parent.Public(), parent)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	key, err := composite.Generate(profile)
	require.NoError(t, err)
	defer key.Destroy()
	public, err := key.PublicKey()
	require.NoError(t, err)
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
	}
	der, err := composite.CreateCompositeSubjectCertificate(issuerTemplate, rootDER, public, parent, limits)
	require.NoError(t, err)
	cert, err := composite.ParseMixedCertificate(der, limits)
	require.NoError(t, err)
	require.NoError(t, composite.CheckMixedIssuer(der, rootDER, limits))
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, root, parent)
	require.NoError(t, err)
	_, algorithm, err := decision.ParseSigningKey(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	password := []byte(rand.Text())
	t.Cleanup(func() { clear(password) })
	encrypted, err := localkey.MarshalEncrypted(key, password)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "issuer.pem")
	require.NoError(t, os.WriteFile(path, encrypted, 0600))
	source := issuers.Local(algorithm, path, password)
	return transitionIssuer{
		parent: root, cert: cert, parentCRL: crl, source: source,
		url:  "http://" + addr + "/crl/" + name,
		spec: registry.IssuerSpec{Profile: algorithm, State: decision.Active, KeyRef: source.Reference()},
	}, path, password
}
