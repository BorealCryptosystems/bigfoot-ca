// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const transitionID = "transition-jwk"

func transitionSigner(t *testing.T, cfg *config.Config) gojose.Signer {
	t.Helper()
	signer, _ := transitionSignerWithKey(t, cfg)
	return signer
}

func transitionSignerWithKey(t *testing.T, cfg *config.Config) (gojose.Signer, *jose.JSONWebKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	p := &provisioner.JWK{
		ID: transitionID, Name: "witness", Type: "JWK",
		Key:             &jose.JSONWebKey{Key: public, KeyID: "witness", Algorithm: string(jose.EdDSA), Use: "sig"},
		SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA", "ML-DSA-65"}},
	}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, p)
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.EdDSA, Key: key}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "witness"))
	require.NoError(t, err)
	return signer, &jose.JSONWebKey{Key: key, KeyID: "witness", Algorithm: string(jose.EdDSA), Use: "sig"}
}

type transitionClient struct {
	http   *http.Client
	base   string
	signer gojose.Signer
}

func newTransitionClient(t *testing.T, cfg *config.Config, root *x509.CertPool, signer gojose.Signer) transitionClient {
	t.Helper()
	c := &http.Client{
		Timeout:       300 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: root.Clone()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(c.CloseIdleConnections)
	return transitionClient{http: c, base: "https://" + cfg.Address + "/1.0/", signer: signer}
}

func (c transitionClient) post(t *testing.T, op, sub string, claims, body map[string]any, want int) []byte {
	t.Helper()
	now := time.Now().Unix()
	claims["jti"] = uuid.NewString()
	claims["iss"] = "witness"
	claims["sub"] = sub
	claims["aud"] = "https://127.0.0.1/1.0/" + op
	claims["iat"] = now + 1
	claims["nbf"] = now - 1
	claims["exp"] = now + 120
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := c.signer.Sign(payload)
	require.NoError(t, err)
	token, err := signed.CompactSerialize()
	require.NoError(t, err)
	body["ott"] = token
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.base+op, bytes.NewReader(encoded))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)
	require.False(t, bytes.Contains(data, []byte(token)))
	if resp.StatusCode != want {
		phase := "response"
		if resp.StatusCode == http.StatusServiceUnavailable && string(data) == "issuer revision unavailable\n" {
			phase = "synchronize"
		}
		t.Fatalf("issuer HTTP expected=%d got=%d phase=%s", want, resp.StatusCode, phase)
	}
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	return data
}

type observedLeaf struct {
	id     uuid.UUID
	name   string
	cert   *x509.Certificate
	issuer *x509.Certificate
}

func (c transitionClient) issue(t *testing.T, name string, pq bool, selected uuid.UUID, want int) observedLeaf {
	t.Helper()
	return c.issueWithKey(t, name, transitionKey(t, pq), selected, want)
}

func (c transitionClient) issueWithKey(t *testing.T, name string, key crypto.Signer, selected uuid.UUID, want int) observedLeaf {
	t.Helper()
	return c.issueInGroup(t, name, key, selected, "", want)
}

func (c transitionClient) issueInGroup(t *testing.T, name string, key crypto.Signer, selected uuid.UUID, group string, want int) observedLeaf {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	h := sha256.Sum256(der)
	claims := map[string]any{"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(h[:])}}
	body := map[string]any{"csr": api.NewCertificateRequest(csr)}
	if group != "" {
		claims["population"] = group
		body["population"] = group
	}
	if selected != uuid.Nil {
		claims["issuerGeneration"] = selected.String()
		body["issuerGeneration"] = selected.String()
	}
	data := c.post(t, "sign", name, claims, body, want)
	if want == http.StatusForbidden || want == http.StatusUnauthorized || want == http.StatusServiceUnavailable {
		require.NotContains(t, string(data), "BEGIN CERTIFICATE")
		if want == http.StatusServiceUnavailable {
			if string(data) == "issuer revision unavailable\n" {
				return observedLeaf{}
			}
			var diagnostic struct {
				ID uuid.UUID `json:"issuanceId"`
			}
			require.NoError(t, json.Unmarshal(data, &diagnostic))
			return observedLeaf{id: diagnostic.ID}
		}
		return observedLeaf{}
	}
	require.Equal(t, http.StatusCreated, want)
	var out api.SignResponse
	require.NoError(t, json.Unmarshal(data, &out))
	require.Len(t, out.CertChainPEM, 2)
	require.Equal(t, out.CertChainPEM[0].Raw, out.ServerPEM.Raw)
	require.Equal(t, out.CertChainPEM[1].Raw, out.CaPEM.Raw)
	require.Equal(t, csr.RawSubjectPublicKeyInfo, out.ServerPEM.RawSubjectPublicKeyInfo)
	id, err := uuid.Parse(out.IssuanceID)
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, id)
	return observedLeaf{id: id, name: name, cert: out.ServerPEM.Certificate, issuer: out.CaPEM.Certificate}
}

func (c transitionClient) revoke(t *testing.T, leaf observedLeaf) {
	t.Helper()
	data := c.post(t, "revoke", leaf.id.String(), map[string]any{}, map[string]any{
		"issuanceId": leaf.id.String(), "serial": leaf.cert.SerialNumber.String(), "passive": true, "reasonCode": 5,
	}, http.StatusOK)
	var out struct {
		Status    string `json:"status"`
		ID        string `json:"issuanceId"`
		Published *bool  `json:"published"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	require.Equal(t, "ok", out.Status)
	require.Equal(t, leaf.id.String(), out.ID)
	require.NotNil(t, out.Published)
	require.False(t, *out.Published)
}

func (c transitionClient) readList(t *testing.T, e transitionIssuer) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url, nil)
	require.NoError(t, err)
	resp, err := c.http.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	data, err := io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	require.NoError(t, err)
	_, err = composite.VerifyIssuerCRL(e.cert.Raw, data, e.url, time.Now())
	require.NoError(t, err)
	return data
}

func (l observedLeaf) check(t *testing.T, c transitionClient, e, other transitionIssuer, revoked bool, subject ...decision.Algorithm) []byte {
	t.Helper()
	_, alg, err := decision.ParseSingleSigner(l.cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	expected := e.spec.Profile
	if len(subject) != 0 {
		require.Len(t, subject, 1)
		expected = subject[0]
	}
	require.Equal(t, expected, alg)
	require.Equal(t, e.cert.Raw, l.issuer.Raw)
	require.Equal(t, []string{e.url}, l.cert.CRLDistributionPoints)
	require.NoError(t, l.cert.CheckSignatureFrom(l.issuer))
	require.Error(t, l.cert.CheckSignatureFrom(other.cert))
	roots, subs := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(e.parent)
	subs.AddCert(l.issuer)
	opts := x509.VerifyOptions{DNSName: l.name, Intermediates: subs, Roots: roots}
	paths, err := l.cert.Verify(opts)
	require.NoError(t, err)
	require.Len(t, paths, 1)
	require.Len(t, paths[0], 3)
	require.Equal(t, e.parent.Raw, paths[0][2].Raw)
	opts.Roots = x509.NewCertPool()
	opts.Roots.AddCert(other.parent)
	_, err = l.cert.Verify(opts)
	require.Error(t, err)
	data := c.readList(t, e)
	list, err := x509.ParseRevocationList(data)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(e.cert))
	_, err = composite.VerifyIssuerCRL(other.cert.Raw, data, other.url, time.Now())
	require.Error(t, err)
	if revoked {
		require.Len(t, list.RevokedCertificateEntries, 1)
		require.Zero(t, l.cert.SerialNumber.Cmp(list.RevokedCertificateEntries[0].SerialNumber))
		require.Equal(t, 5, list.RevokedCertificateEntries[0].ReasonCode)
	} else {
		require.Empty(t, list.RevokedCertificateEntries)
	}
	return data
}

func (l observedLeaf) receipt(t *testing.T, s *registry.Store, e transitionIssuer) {
	t.Helper()
	r, err := s.Receipt(l.id)
	require.NoError(t, err)
	require.Equal(t, l.cert.Raw, r.Leaf)
	require.Equal(t, registry.Digest(sha256.Sum256(l.cert.Raw)), r.Fingerprint)
	v, err := s.Issuance(l.id)
	require.NoError(t, err)
	require.Equal(t, e.spec.Path, v.Request.Path)
	require.Equal(t, l.cert.SerialNumber.String(), v.Request.Serial)
	require.Equal(t, e.spec.CRLScope, v.Request.Publication)
}
