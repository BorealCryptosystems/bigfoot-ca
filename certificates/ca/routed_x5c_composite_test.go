// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedX5CCompositeToken(t *testing.T) {
	exerciseRoutedX5CToken(t, "", "Ed25519")
}

func TestRoutedX5CCompositeTokenCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseRoutedX5CToken(t, binary, "Ed25519")
}

func TestRoutedX5CCompositeMLDSA(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, profile := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(profile, func(t *testing.T) {
			t.Run("SDK", func(t *testing.T) {
				exerciseRoutedX5CToken(t, "", profile)
			})
			t.Run("CLI", func(t *testing.T) {
				exerciseRoutedX5CToken(t, binary, profile)
			})
		})
	}
}

func exerciseRoutedX5CToken(t *testing.T, binary, profile string) {
	t.Helper()
	root, auth, key := x5cCompositeCredential(t)
	f := newRevocationProfileFixture(t, profile, false, revocationFixtureOptions{
		X5C: true, X5CRoots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}),
		CompositeIssuer: composite.MLDSA44Ed25519, SubjectTemplate: &config.ASN1DN{},
	})
	var subjectKey crypto.Signer
	if profile == "Ed25519" {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		subjectKey = private
	} else {
		subjectKey = issuerAdminSigningKey(t, profile)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "x5c.example"}, DNSNames: []string{"x5c.example"},
	}, subjectKey)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	defer client.CloseIdleConnections()
	posts := f.issuancePosts.Load()
	var issued *x509.Certificate
	if binary == "" {
		token := x5cCompositeToken(t, key, auth, root, der, "proof-witness")
		request := &api.SignRequest{CsrPEM: api.CertificateRequest{CertificateRequest: csr}, OTT: token}
		response, err := client.Sign(request)
		require.NoError(t, err)
		issued = response.ServerPEM.Certificate
		stored, err := f.store.ByLeaf(issued.Raw)
		require.NoError(t, err)
		require.Equal(t, stored.ID.String(), response.IssuanceID)
		require.Equal(t, posts+1, f.issuancePosts.Load())
		response, err = client.Sign(request)
		require.Nil(t, response)
		var refusal *errs.Error
		require.ErrorAs(t, err, &refusal)
		require.Equal(t, http.StatusUnauthorized, refusal.StatusCode())
		limits := registry.InventoryLimits{MaxRows: 10000, MaxBytes: 16 << 20}
		before, err := f.store.Inventory(t.Context(), limits)
		require.NoError(t, err)
		for _, kind := range []string{"selector", "foreign-provisioner", "changed-csr", "signed-selector", "null-selector", "selector-alias"} {
			t.Run(kind, func(t *testing.T) {
				claimCSR, issuer := der, "proof-witness"
				if kind == "foreign-provisioner" {
					issuer = "foreign"
				}
				if kind == "changed-csr" {
					claimCSR = []byte("different signed CSR")
				}
				extra := map[string]any{}
				switch kind {
				case "signed-selector":
					extra["issuerGeneration"] = uuid.NewString()
				case "null-selector":
					extra["issuerGeneration"] = nil
				case "selector-alias":
					extra["IssuerGeneration"] = uuid.NewString()
				}
				request.OTT = x5cCompositeToken(t, key, auth, root, claimCSR, issuer, extra)
				request.IssuerGeneration = nil
				if kind == "selector" {
					selector := uuid.NewString()
					request.IssuerGeneration = &selector
				}
				response, err := client.Sign(request)
				require.Error(t, err)
				require.Nil(t, response)
				if len(extra) != 0 {
					var refusal *errs.Error
					require.ErrorAs(t, err, &refusal)
					require.Equal(t, http.StatusForbidden, refusal.StatusCode())
				}
				after, err := f.store.Inventory(t.Context(), limits)
				require.NoError(t, err)
				require.Equal(t, before.Issuances, after.Issuances)
			})
		}
	} else {
		dir := t.TempDir()
		csrPath, certPath := filepath.Join(dir, "request.csr"), filepath.Join(dir, "issued.crt")
		authPath, keyPath := filepath.Join(dir, "auth.crt"), filepath.Join(dir, "auth.key")
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})...)
		require.NoError(t, os.WriteFile(authPath, chain, 0600))
		require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0600))
		password, err := os.ReadFile(f.password)
		require.NoError(t, err)
		defer clear(password)
		_, err = pemutil.Serialize(key, pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, binary, "ca", "sign", "--ca-url="+f.client.base, "--root="+f.root,
			"--ca-root="+f.holderRoot, "--x5c-cert="+authPath, "--x5c-key="+keyPath,
			"--password-file="+f.password, "--provisioner=proof-witness", csrPath, certPath).CombinedOutput()
		require.NoError(t, ctx.Err())
		require.False(t, bytes.Contains(out, password))
		require.NoError(t, err, "CLI: %s", out)
		require.Equal(t, posts+1, f.issuancePosts.Load())
		chainPEM, err := pemutil.ReadCertificateBundle(certPath)
		require.NoError(t, err)
		require.Len(t, chainPEM, 2)
		issued = chainPEM[0]
		stored, err := f.store.ByLeaf(issued.Raw)
		require.NoError(t, err)
		require.Contains(t, string(out), "Issuance "+stored.ID.String()+".")
	}
	stored, err := f.store.ByLeaf(issued.Raw)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(der), stored.Request.CSRHash)
	require.Equal(t, sha256.Sum256([]byte("routed-x5c")), stored.Request.Provisioner)
	require.Equal(t, csr.RawSubjectPublicKeyInfo, issued.RawSubjectPublicKeyInfo)
	path, err := f.store.LoadPath(stored.Request.Path)
	require.NoError(t, err)
	require.NoError(t, composite.CheckMixedIssuer(issued.Raw, path.DER[len(path.DER)-1], composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}))
}

func x5cCompositeCredential(t *testing.T) ([]byte, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "X5C credential root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "X5C operator"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, root, key.Public(), rootKey)
	require.NoError(t, err)
	return der, leaf, key
}

func x5cCompositeToken(t *testing.T, key *ecdsa.PrivateKey, auth, root, csr []byte, issuer string, extra ...map[string]any) string {
	t.Helper()
	digest := sha256.Sum256(csr)
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": issuer, "sub": "x5c.example", "sans": []string{"x5c.example"}, "jti": uuid.NewString(),
		"aud": "https://127.0.0.1/1.0/sign#x5c/" + issuer, "iat": now, "nbf": now - 1, "exp": now + 120,
		"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
	}
	for _, fields := range extra {
		for name, value := range fields {
			claims[name] = value
		}
	}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("x5c", []string{
		base64.StdEncoding.EncodeToString(auth), base64.StdEncoding.EncodeToString(root),
	}))
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	token, err := signed.CompactSerialize()
	require.NoError(t, err)
	return token
}
