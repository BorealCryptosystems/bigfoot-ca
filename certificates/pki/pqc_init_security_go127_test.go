// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func checkPKIValidity(t *testing.T, rootDER, issuerDER []byte) {
	t.Helper()
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(issuerDER)
	require.NoError(t, err)
	require.False(t, issuer.NotBefore.Before(root.NotBefore), "intermediate starts before its root")
	require.False(t, issuer.NotAfter.After(root.NotAfter), "intermediate outlives its root")
	require.True(t, issuer.NotBefore.Before(issuer.NotAfter))
}

func TestCompositeImportedRootValidity(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	pass := slhTestPassword(t)
	path := filepath.Join(t.TempDir(), "imported.key")
	spki, err := localkey.CreateEncrypted(path, profile, pass)
	require.NoError(t, err)
	signer, err := localkey.OpenEncrypted(path, profile, spki, pass)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root, err := signer.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Short-lived root"},
		NotBefore: now.Add(-5 * time.Second), NotAfter: now.Add(15 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, signer.PublicKey(), hierarchyDERLimits)
	require.NoError(t, err)
	p := newCompositeTestPKI(t, profile)
	imported := &CompositeRootImport{CertificateDER: root, KeyPath: path, Password: pass}
	require.NoError(t, p.GenerateCompositeHierarchy("test", "test", pass, imported))
	checkPKIValidity(t, root, compositePEM(t, p.Files[p.Intermediate]))
	start, end, err := pqcIntermediateValidity(root, now)
	require.NoError(t, err)
	require.Equal(t, now.Add(-5*time.Second), start)
	require.Equal(t, now.Add(15*time.Minute), end)
	for _, invalid := range []time.Time{start.Add(-time.Second), end, end.Add(time.Second)} {
		_, _, err = pqcIntermediateValidity(root, invalid)
		require.Error(t, err)
	}
	_, _, err = pqcIntermediateValidity(nil, now)
	require.Error(t, err)
}

func checkServiceLeaf(t *testing.T, p *PKI, service *x509.Certificate) {
	t.Helper()
	require.True(t, service.BasicConstraintsValid)
	require.False(t, service.IsCA)
	require.Equal(t, x509.KeyUsageDigitalSignature, service.KeyUsage)
	require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, service.ExtKeyUsage)
	require.Empty(t, service.UnknownExtKeyUsage)
	require.Equal(t, p.serviceTLS.Cert, p.serviceTLS.Root)
	require.Equal(t, p.serviceTLS.Root, p.Defaults.Root)
	hash := sha256.Sum256(service.Raw)
	require.Equal(t, hex.EncodeToString(hash[:]), p.Defaults.Fingerprint)
}

func TestPKIServiceLeafPin(t *testing.T) {
	p := newCompositeTestPKI(t, composite.MLDSA44Ed25519)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "service.crt"), filepath.Join(dir, "key")
	password := slhTestPassword(t)
	require.NoError(t, p.generatePQCServiceTLS("test", password, certPath, keyPath))
	require.NoError(t, os.WriteFile(certPath, p.Files[certPath], 0600))
	anchor, err := authority.LoadServiceTLSRoot(certPath)
	require.NoError(t, err)
	checkServiceLeaf(t, p, anchor)
	_, _, err = pqcIntermediateValidity(anchor.Raw, time.Now())
	require.Error(t, err)
	key, err := pemutil.Parse(p.Files[keyPath], pemutil.WithPassword(password))
	require.NoError(t, err)
	signer := key.(ed25519.PrivateKey)
	defer clear(signer)
	identity := tls.Certificate{Certificate: [][]byte{anchor.Raw}, PrivateKey: signer, Leaf: anchor}
	require.NoError(t, authority.VerifyServiceTLSIdentity(&identity, anchor, p.DnsNames))
	require.Error(t, authority.VerifyServiceTLSIdentity(&identity, anchor, []string{"other.invalid"}))
	extra := identity
	extra.Certificate = [][]byte{anchor.Raw, anchor.Raw}
	require.Error(t, authority.VerifyServiceTLSIdentity(&extra, anchor, p.DnsNames))
	health := func(id tls.Certificate) error {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/health", api.Health)
		server := httptest.NewUnstartedServer(mux)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{id}}
		server.StartTLS()
		defer server.Close()
		client, err := ca.NewClient(server.URL, ca.WithRootFile(certPath))
		require.NoError(t, err)
		result, err := client.HealthWithContext(t.Context())
		if err == nil {
			require.Equal(t, "ok", result.Status)
		}
		return err
	}
	require.NoError(t, health(identity))
	// A fresh certificate with the very same public key and server names
	// cannot replace the pinned DER or exercise CA privileges.
	changed := *anchor
	changed.SerialNumber = new(big.Int).Add(anchor.SerialNumber, big.NewInt(1))
	otherDER, err := x509.CreateCertificate(rand.Reader, &changed, &changed, signer.Public(), signer)
	require.NoError(t, err)
	other, err := x509.ParseCertificate(otherDER)
	require.NoError(t, err)
	alt := tls.Certificate{Certificate: [][]byte{otherDER}, PrivateKey: signer, Leaf: other}
	require.Error(t, authority.VerifyServiceTLSIdentity(&alt, anchor, p.DnsNames))
	require.Error(t, health(alt))
	require.Error(t, other.CheckSignatureFrom(anchor))
}

func TestPKIRejectInvalidServiceLeafPin(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	defer clear(key)
	now := time.Now().UTC()
	for _, what := range []string{"bad-signature", "ca-right", "client-auth", "missing-usage", "issuer-name", "no-constraints", "expired"} {
		t.Run(what, func(t *testing.T) {
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test service"},
				IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			issuer := *tmpl
			switch what {
			case "ca-right":
				tmpl.KeyUsage |= x509.KeyUsageCertSign
			case "client-auth":
				tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
			case "missing-usage":
				tmpl.ExtKeyUsage = nil
			case "issuer-name":
				issuer.Subject.CommonName = "another issuer"
			case "no-constraints":
				tmpl.BasicConstraintsValid = false
			case "expired":
				tmpl.NotAfter = now.Add(-time.Minute)
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, &issuer, public, key)
			require.NoError(t, err)
			if what == "bad-signature" {
				der[len(der)-1] ^= 1
			}
			path := filepath.Join(t.TempDir(), "pin.crt")
			require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
			_, err = authority.LoadServiceTLSRoot(path)
			require.Error(t, err)
		})
	}
}
