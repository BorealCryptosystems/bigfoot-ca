// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func routedMLKey(t *testing.T) scopedKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "third"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	_, alg, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "third.pem")
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(path, 0600))
	require.NoError(t, err)
	return scopedKey{cert: cert, alg: alg, source: issuers.Local(alg, path, pass)}
}

func routedPolicy(t *testing.T, v registry.IssuerSpec) decision.Policy {
	t.Helper()
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	return decision.Policy{
		Scope: decision.Scope{
			Protocol: decision.Native, Provisioner: "native", Population: "all", Generation: v.Path.Generation, Signer: v.Profile,
			Subject: decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
		},
		Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
	}
}

func TestRoutedNativeHTTP(t *testing.T) {
	first := newScopedKey(t, "first")
	f := newRuntimeFixture(t, []scopedKey{first, routedMLKey(t)}, []string{"https://ca.example/crl/one", "https://ca.example/crl/three"})
	one, three := f.paths[0].Generation, f.paths[1].Generation
	activate := func(fixed bool, index int) authority.IssuerCandidate {
		t.Helper()
		candidate := f.propose(t, []decision.IssuerState{decision.Active, decision.Active}, func(q *registry.RevisionSpec, p *authority.IssuerPolicies) {
			b := registry.IssuerBinding{Protocol: registry.Native, Provisioner: "native"}
			if fixed {
				b.Fixed = one
			} else {
				b.Allowed = []uuid.UUID{one, three}
				b.Default = f.paths[index].Generation
			}
			q.Bindings = []registry.IssuerBinding{b}
			for _, v := range q.Issuers {
				row := routedPolicy(t, v)
				p.Certificates = append(p.Certificates, row)
				p.Revocation = append(p.Revocation, authority.RevocationGrant{Token: true,
					Policy: decision.Policy{Scope: row.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
			}
		})
		if fixed {
			for _, ref := range f.refs {
				require.NoError(t, f.r.Prepublish(t.Context(), permit(candidate, authority.PublishCandidate), candidate, ref))
			}
		}
		_, err := f.r.Activate(t.Context(), permit(candidate, authority.ChangeRevision), candidate)
		require.NoError(t, err)
		return candidate
	}
	activate(true, 0)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	p := &provisioner.JWK{
		ID: "native", Type: "JWK", Name: "test", Key: &jose.JSONWebKey{Key: pub, KeyID: "one", Algorithm: string(jose.EdDSA), Use: "sig"},
		SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}},
	}
	cfg := &config.Config{
		DNSNames:        []string{"ca.example"},
		DB:              &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "db")},
		AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{p}},
		CRL:             &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}},
	}
	a, err := authority.NewEmbedded(authority.WithConfig(cfg), authority.WithX509Signer(first.cert, first.key), authority.WithX509RootCerts(first.cert), authority.WithIssuerRuntime(f.r))
	require.NoError(t, err)
	defer func() { require.NoError(t, a.Shutdown()) }()
	mux := chi.NewRouter()
	mux.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), a)))
		})
	})
	mux.Route("/1.0", func(router chi.Router) { Route(router) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf.example"}, DNSNames: []string{"leaf.example"},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	encoded, err := json.Marshal(CertificateRequest{csr})
	require.NoError(t, err)
	digest := sha256.Sum256(der)
	proof := fmt.Sprintf(`,"cnf":{"x5rt#S256":%q}`, base64.RawURLEncoding.EncodeToString(digest[:]))
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.EdDSA, Key: priv}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "one"))
	require.NoError(t, err)
	token := func(extra string) string {
		t.Helper()
		now := time.Now().Unix()
		claims := fmt.Sprintf(`{"jti":%q,"iss":"test","sub":"leaf.example","aud":"https://ca.example/1.0/sign","iat":%d,"nbf":%d,"exp":%d%s}`, uuid.NewString(), now+1, now-1, now+120, extra)
		signed, err := signer.Sign([]byte(claims))
		require.NoError(t, err)
		ott, err := signed.CompactSerialize()
		require.NoError(t, err)
		return ott
	}
	post := func(ott, extra string, status, index int) {
		t.Helper()
		body := fmt.Sprintf(`{"csr":%s,"ott":%q%s}`, encoded, ott, extra)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/1.0/sign", bytes.NewBufferString(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		defer func() { require.NoError(t, resp.Body.Close()) }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		require.NoError(t, err)
		require.False(t, bytes.Contains(data, []byte(ott)))
		require.Equal(t, status, resp.StatusCode)
		if status != http.StatusCreated {
			require.NotContains(t, string(data), "BEGIN CERTIFICATE")
			return
		}
		var got SignResponse
		require.NoError(t, json.Unmarshal(data, &got))
		id, err := uuid.Parse(got.IssuanceID)
		require.NoError(t, err)
		require.NotEqual(t, uuid.Nil, id)
		require.Len(t, got.CertChainPEM, 2)
		require.Equal(t, got.ServerPEM.Raw, got.CertChainPEM[0].Raw)
		require.Equal(t, f.keys[index].cert.Raw, got.CertChainPEM[1].Raw)
		require.Equal(t, f.keys[index].cert.Raw, got.CaPEM.Raw)
		require.NoError(t, got.ServerPEM.CheckSignatureFrom(f.keys[index].cert))
		require.Error(t, got.ServerPEM.CheckSignatureFrom(f.keys[1-index].cert))
		require.Equal(t, []string{f.urls[index]}, got.ServerPEM.CRLDistributionPoints)
		require.Equal(t, csr.RawSubjectPublicKeyInfo, got.ServerPEM.RawSubjectPublicKeyInfo)
		profile, err := f.s.IssuedProfile(id)
		require.NoError(t, err)
		require.Equal(t, routedPolicy(t, registry.IssuerSpec{}).Scope.Subject, profile)
	}
	choose := func(id uuid.UUID) string { return fmt.Sprintf(`,"issuerGeneration":%q`, id) }
	e1, e3, other := choose(one), choose(three), choose(uuid.New())
	standalone, err := authority.NewEmbedded(authority.WithConfig(&config.Config{
		DNSNames:        []string{"ca.example"},
		AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{&provisioner.JWK{ID: p.ID, Name: p.Name, Type: p.Type, Key: p.Key}}},
	}), authority.WithX509Signer(first.cert, first.key), authority.WithX509RootCerts(first.cert))
	require.NoError(t, err)
	defer func() { require.NoError(t, standalone.Shutdown()) }()
	_, err = standalone.AuthorizeSign(token(proof + e1))
	require.ErrorIs(t, err, authority.ErrRevisionRequired)
	_, err = standalone.AuthorizeSign(token(""))
	require.NoError(t, err)
	post(token(proof+e1), e1, 403, -1)
	post(token(""), "", 201, 0)
	activate(false, 0)
	ott := token(proof)
	post(ott, "", 201, 0)
	post(ott, "", 401, -1)
	post(token(proof+e3), e3, 201, 1)
	post(token(""), "", 403, -1)
	post(token(proof), e3, 403, -1)
	post(token(proof+e3), "", 403, -1)
	post(token(proof+e3), e1, 403, -1)
	post(token(proof+other), other, 403, -1)
	// Duplicate claims fail JWT decoding before dispatch to the authorized binding.
	post(token(proof+e3+e3), e3, 401, -1)
	post(token(proof+proof), "", 401, -1)
	post(token(proof+e3), e3+e3, 400, -1)
	post(token(proof), `,"issuerGeneration":null`, 400, -1)
	post(token(proof), `,"issuerGeneration":""`, 400, -1)
	post(token(proof), `,"templateData":{"input":"other"}`, 403, -1)
	post(token(`,"cnf":{"x5rt#S256":"invalid"}`), "", 403, -1)
	post(token(proof+`,"IssuerGeneration":null`), "", 403, -1)
	post("invalid", "", 401, -1)
	_, err = a.SignWithContext(t.Context(), csr, provisioner.SignOptions{})
	require.ErrorIs(t, err, authority.ErrRevisionRequired)
	current := activate(false, 1)
	post(token(proof), "", 201, 1)
	post(token(proof+e1), e1, 201, 0)
	require.NoError(t, current.Keys.Retire(three))
	post(token(proof), "", 403, -1)
	post(token(proof+e3), e3, 403, -1)
}
