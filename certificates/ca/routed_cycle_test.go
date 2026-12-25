// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	gojose "github.com/go-jose/go-jose/v4"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func (c transitionClient) holder(t *testing.T, leaf observedLeaf, key crypto.Signer) transitionClient {
	t.Helper()
	tr := c.http.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw, leaf.issuer.Raw}, PrivateKey: key}}
	client := *c.http
	client.Transport = tr
	t.Cleanup(client.CloseIdleConnections)
	c.http = &client
	return c
}

func (c transitionClient) successor(t *testing.T, op string, body []byte, headers http.Header, want int) observedLeaf {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.base+op, bytes.NewReader(body))
	require.NoError(t, err)
	for k, v := range headers {
		req.Header[k] = v
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)
	require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	require.Equal(t, want, resp.StatusCode, op)
	if want != http.StatusCreated {
		require.NotContains(t, string(data), "BEGIN CERTIFICATE")
		if want == http.StatusServiceUnavailable {
			var problem struct {
				ID      string `json:"issuanceId"`
				Message string `json:"message"`
				Status  int    `json:"status"`
			}
			require.NoError(t, json.Unmarshal(data, &problem))
			require.Equal(t, want, problem.Status)
			require.Contains(t, problem.Message, "Do not resubmit")
			return observedLeaf{id: uuid.MustParse(problem.ID)}
		}
		require.NotContains(t, string(data), "issuanceId")
		return observedLeaf{}
	}
	var out api.SignResponse
	require.NoError(t, json.Unmarshal(data, &out))
	require.Len(t, out.CertChainPEM, 2)
	require.Equal(t, out.CertChainPEM[0].Raw, out.ServerPEM.Raw)
	require.Equal(t, out.CertChainPEM[1].Raw, out.CaPEM.Raw)
	id, err := uuid.Parse(out.IssuanceID)
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, id)
	return observedLeaf{id: id, name: out.ServerPEM.Subject.CommonName, cert: out.ServerPEM.Certificate, issuer: out.CaPEM.Certificate}
}

func successorBody(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"ignored.example"}}, key)
	require.NoError(t, err)
	body, err := json.Marshal(map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	require.NoError(t, err)
	return body
}

func TestRoutedCycleHTTP(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	third := makeTransitionIssuer(t, "three", cfg.InsecureAddress, true)
	root := filepath.Join(t.TempDir(), "holder-root.pem")
	require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.parent.Raw}), 0600))
	otherRoot := filepath.Join(t.TempDir(), "holder-ml.pem")
	require.NoError(t, os.WriteFile(otherRoot, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: third.parent.Raw}), 0600))
	cfg.Root = append(cfg.Root, root, otherRoot)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	f.transitionPolicy(t, []transitionIssuer{first}, first.spec.CRLScope, rights, true, 0)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	version, err := instance.renewer.ServiceChainVersion()
	require.NoError(t, err)
	require.NotZero(t, version)
	a := newTransitionClient(t, cfg, roots, signer)
	key := transitionKey(t, false)
	old := a.issueWithKey(t, "first.example", key, uuid.Nil, http.StatusCreated)
	third.register(t, f.store)
	f.transitionPolicy(t, []transitionIssuer{first, third}, third.spec.CRLScope, rights, true, 0)
	stable, err := instance.renewer.ServiceChainVersion()
	require.NoError(t, err)
	require.Equal(t, version, stable)
	instance.renewer.Run()
	instance.renewer.renewCertificate()
	updated, err := instance.renewer.ServiceChainVersion()
	require.NoError(t, err)
	require.NotEqual(t, version, updated)
	old.receipt(t, f.store, first)
	h := a.holder(t, old, key)
	a.successor(t, "renew", nil, nil, 403)
	h.successor(t, "renew?issuerGeneration="+third.spec.Path.Generation.String(), nil, nil, 400)
	h.successor(t, "renew", []byte(`{"issuerGeneration":"other"}`), nil, 400)
	h.successor(t, "rekey", nil, nil, 400)
	h.successor(t, "rekey", []byte(`{"csr":"","csr":""}`), nil, 400)
	h.successor(t, "rekey", successorBody(t, key), nil, 403)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	h.successor(t, "rekey", successorBody(t, other), nil, 403)
	renewed := h.successor(t, "renew", nil, nil, 201)
	require.Equal(t, old.cert.RawSubjectPublicKeyInfo, renewed.cert.RawSubjectPublicKeyInfo)
	h.successor(t, "renew", nil, nil, 403)
	replacement := transitionKey(t, false)
	rekeyed := h.successor(t, "rekey", successorBody(t, replacement), nil, 201)
	spki, err := x509.MarshalPKIXPublicKey(replacement.Public())
	require.NoError(t, err)
	require.Equal(t, spki, rekeyed.cert.RawSubjectPublicKeyInfo)
	for _, next := range []observedLeaf{renewed, rekeyed} {
		require.NotEqual(t, old.id, next.id)
		require.Equal(t, old.cert.RawSubject, next.cert.RawSubject)
		require.Equal(t, old.cert.DNSNames, next.cert.DNSNames)
		require.Equal(t, []string{first.url}, next.cert.CRLDistributionPoints)
		require.Equal(t, first.cert.Raw, next.issuer.Raw)
		require.NoError(t, next.cert.CheckSignatureFrom(first.cert))
		prior, err := f.store.ByLeaf(next.cert.Raw)
		require.NoError(t, err)
		require.Equal(t, old.id, prior.Request.Previous)
		require.Equal(t, first.spec.Path, prior.Request.Path)
	}
	h.successor(t, "renew", nil, http.Header{"Authorization": {"Bearer invalid"}}, 401)
	h.successor(t, "renew", nil, http.Header{"Authorization": {"Bearer invalid", "Bearer second"}}, 400)
	renewal := holderToken(t, rekeyed, replacement, "/renew")
	a.successor(t, "renew", nil, holderToken(t, rekeyed, key, "/renew"), 401)
	a.successor(t, "renew", nil, holderToken(t, rekeyed, replacement, "/rekey"), 401)
	a.successor(t, "renew", nil, holderToken(t, rekeyed, replacement, "/renew", map[string]any{"issuerGeneration": third.spec.Path.Generation.String()}), 401)
	byToken := a.successor(t, "renew", nil, renewal, 201)
	require.Equal(t, rekeyed.cert.RawSubjectPublicKeyInfo, byToken.cert.RawSubjectPublicKeyInfo)
	require.Equal(t, first.cert.Raw, byToken.issuer.Raw)
	a.successor(t, "renew", nil, renewal, 401)
	a.revoke(t, renewed)
	a.holder(t, renewed, key).successor(t, "renew", nil, nil, 403)
	t.Run("ML-DSA", func(t *testing.T) {
		key := transitionKey(t, true)
		issued := a.issueWithKey(t, "pq.example", key, uuid.Nil, 201)
		holder := a.holder(t, issued, key)
		renewed := holder.successor(t, "renew", nil, nil, 201)
		replaced := holder.successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, 201)
		require.Equal(t, issued.cert.RawSubjectPublicKeyInfo, renewed.cert.RawSubjectPublicKeyInfo)
		require.NotEqual(t, issued.cert.RawSubjectPublicKeyInfo, replaced.cert.RawSubjectPublicKeyInfo)
		for _, leaf := range []observedLeaf{renewed, replaced} {
			require.NoError(t, leaf.cert.CheckSignatureFrom(third.cert))
			r, err := f.store.ByLeaf(leaf.cert.Raw)
			require.NoError(t, err)
			require.Equal(t, issued.id, r.Request.Previous)
		}
	})
	require.NoError(t, f.store.Close())
	a.holder(t, byToken, replacement).successor(t, "renew", nil, nil, 403)
}

func holderToken(t *testing.T, leaf observedLeaf, key crypto.Signer, op string, extras ...map[string]any) http.Header {
	t.Helper()
	chain := []string{base64.StdEncoding.EncodeToString(leaf.cert.Raw), base64.StdEncoding.EncodeToString(leaf.issuer.Raw)}
	opts := new(gojose.SignerOptions).WithType("JWT").WithHeader("x5cInsecure", chain)
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.ES256, Key: key}, opts)
	require.NoError(t, err)
	now := time.Now().Unix()
	fields := map[string]any{"iss": "step-ca-client/1.0", "sub": leaf.name, "aud": "https://127.0.0.1" + op, "nbf": now, "iat": now, "exp": now + 300}
	for _, extra := range extras {
		for name, v := range extra {
			fields[name] = v
		}
	}
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	v, err := signer.Sign(data)
	require.NoError(t, err)
	token, err := v.CompactSerialize()
	require.NoError(t, err)
	return http.Header{"Authorization": {"Bearer " + token}}
}
