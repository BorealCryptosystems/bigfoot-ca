// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type scopedKey struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	alg    decision.Algorithm
	source issuers.Source
}

func newScopedKey(t *testing.T, name string) scopedKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err = x509.ParseCertificate(raw)
	require.NoError(t, err)
	_, alg, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ca.pem")
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(path, 0600))
	require.NoError(t, err)
	return scopedKey{cert, key, alg, issuers.Local(alg, path, pass)}
}

func scopedStore(t *testing.T, k scopedKey) (string, registry.Config, *registry.Store) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "registry")
	site, err := registry.Begin(dir, registry.Bolt, k.source.Reference(), sha256.Sum256([]byte("local authority")))
	require.NoError(t, err)
	der, err := k.source.CreateCSR(k.cert.RawSubject, k.cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	cfg, err := registry.Resume(dir, site, der, k.source.CheckPossession)
	require.NoError(t, err)
	s, err := registry.Open(dir, cfg)
	require.NoError(t, err)
	return dir, cfg, s
}

func scopedPath(t *testing.T, s *registry.Store, k scopedKey) registry.Path {
	t.Helper()
	pin := sha256.Sum256(k.cert.Raw)
	require.NoError(t, s.PinAnchor(k.cert.Raw, pin, time.Now()))
	path, err := s.RegisterPath(uuid.New(), k.source.Reference(), pin, nil, time.Now())
	require.NoError(t, err)
	return path
}

func scopedClientLeaf(t *testing.T, s *registry.Store, k scopedKey, path registry.Path, ref registry.Digest, rawURL string) (tls.Certificate, uuid.UUID) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(25), Subject: pkix.Name{CommonName: "subscriber.example"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		CRLDistributionPoints: []string{rawURL},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, k.cert, &key.PublicKey, k.key)
	require.NoError(t, err)
	leaf, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	digest := func(text string) registry.Digest { return sha256.Sum256([]byte(text)) }
	r := registry.Request{
		Path: path, Protocol: registry.Native, Operation: registry.Issue, Serial: "25", SPKI: leaf.RawSubjectPublicKeyInfo,
		Revision: 1, Principal: digest("original owner"), Provisioner: digest("jwk-one"), RequestHash: digest("csr"),
		TBSHash: sha256.Sum256(leaf.RawTBSCertificate), Publication: ref, Intent: digest("issued before restart"),
		Profile: digest("P256"), Proof: digest("possession"),
	}
	id, err := s.Reserve(r)
	require.NoError(t, err)
	require.NoError(t, s.Complete(id, der, time.Now()))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, id
}

func scopedRule(path registry.Path, k scopedKey, ref registry.Digest) authority.ListPolicy {
	scope := decision.Scope{Protocol: decision.Publisher, Provisioner: "crl", Population: "all", Generation: path.Generation, Signer: k.alg}
	return authority.ListPolicy{Scope: ref, Policy: decision.Policy{Scope: scope, Global: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted}}
}

func scopedCatalog(t *testing.T, s *registry.Store, keys []scopedKey, paths []registry.Path) (*registry.Guard, *issuers.Catalog) {
	t.Helper()
	var handles []*issuers.Handle
	for n, k := range keys {
		h, err := issuers.Open(s, paths[n], k.source, time.Now())
		require.NoError(t, err)
		handles = append(handles, h)
	}
	cat, err := issuers.NewCatalog(handles, []identity.PublicKey{}, 16)
	require.NoError(t, err)
	g, err := registry.NewGuard([]*registry.Store{s}, 300*time.Second, 16)
	require.NoError(t, err)
	return g, cat
}

func scopedHTTP(t *testing.T, client *http.Client, method, raw, body, etag string, want int) ([]byte, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, raw, strings.NewReader(body))
	require.NoError(t, err)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	require.NoError(t, err)
	require.Equal(t, want, resp.StatusCode, method+" "+raw)
	if want >= 400 {
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	}
	return b, resp.Header.Get("ETag")
}

func TestScopedDistribution(t *testing.T) {
	keys := []scopedKey{newScopedKey(t, "first CA"), newScopedKey(t, "third CA")}
	dir, cfg, s := scopedStore(t, keys[0])
	defer func() { require.NoError(t, s.Close()) }()
	paths := []registry.Path{scopedPath(t, s, keys[0]), scopedPath(t, s, keys[1])}
	mux := chi.NewRouter()
	var auth *authority.Authority
	mux.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), auth)))
		})
	})
	Route(mux)
	mux.Route("/1.0", func(r chi.Router) { Route(r) })
	server := httptest.NewUnstartedServer(mux)
	root := "https://" + server.Listener.Addr().String()
	defer server.Close()
	one, alias, three := root+"/crl", root+"/1.0/crl", root+"/crl/third"
	first, err := s.RegisterCRLScope(registry.CRLScope{Owner: paths[0], IDP: one, Aliases: []string{alias}})
	require.NoError(t, err)
	third, err := s.RegisterCRLScope(registry.CRLScope{Owner: paths[1], IDP: three})
	require.NoError(t, err)
	cred, id := scopedClientLeaf(t, s, keys[0], paths[0], first, one)
	profile, err := s.IssuedProfile(id)
	require.NoError(t, err)
	revScope := decision.Scope{Protocol: decision.Native, Provisioner: "jwk-one", Population: "all",
		Generation: paths[0].Generation, Signer: keys[0].alg, Subject: profile}
	grant := authority.RevocationGrant{Self: true, Policy: decision.Policy{Scope: revScope, Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny}}}
	rules := []authority.ListPolicy{scopedRule(paths[0], keys[0], first), scopedRule(paths[1], keys[1], third)}
	roots := x509.NewCertPool()
	roots.AddCert(keys[0].cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	var client *http.Client
	read := func(ctx context.Context, raw string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, registry.ErrUncertain
		}
		return io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	}
	g, cat := scopedCatalog(t, s, keys, paths)
	defer func() { require.NoError(t, cat.Close()) }()
	x, err := authority.NewScopedLists(s, g, cat, rules, []authority.RevocationGrant{grant}, time.Hour, read)
	require.NoError(t, err)
	legacy := &config.Config{DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")}}
	auth, err = authority.NewEmbedded(authority.WithConfig(legacy), authority.WithX509Signer(keys[0].cert, keys[0].key),
		authority.WithX509RootCerts(keys[0].cert), authority.WithScopedLists(x))
	require.NoError(t, err)
	defer func() { require.NoError(t, auth.Shutdown()) }()
	server.StartTLS()
	client = server.Client()
	client.Timeout = 300 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if err := x.Refresh(t.Context(), false); err != nil {
		for _, ref := range []registry.Digest{first, third} {
			h, readErr := s.CRLStatus(ref)
			t.Logf("read=%v reserved=%s staged=%v published=%s", readErr, h.Reserved, h.Staged != (registry.Digest{}), h.Published.Number)
		}
		t.Fatal(err)
	}
	initial, tag := scopedHTTP(t, client, "GET", one, "", "", 200)
	initialAlias, aliasTag := scopedHTTP(t, client, "GET", alias, "", tag, 200)
	require.Equal(t, initial, initialAlias)
	require.NotEmpty(t, tag)
	require.NotEqual(t, tag, aliasTag)
	other, otherTag := scopedHTTP(t, client, "GET", three, "", tag, 200)
	require.NotEqual(t, initial, other)
	require.NotEqual(t, tag, otherTag)
	for n, der := range [][]byte{initial, other} {
		list, err := composite.VerifyIssuerCRL(keys[n].cert.Raw, der, []string{one, three}[n], time.Now())
		require.NoError(t, err)
		require.Equal(t, "1", list.Number.String())
		require.Empty(t, list.RevokedCertificateEntries)
	}
	scopedHTTP(t, client, "GET", one, "", tag, 304)
	scopedHTTP(t, client, "GET", root+"/crl/unknown", "", "", 404)
	scopedHTTP(t, client, "GET", three+"?pem", "", "", 404)
	_, err = auth.GetCertificateRevocationList()
	require.Error(t, err)
	payload := fmt.Sprintf(`{"passive":true,"issuanceId":"%s","reasonCode":1}`, id)
	scopedHTTP(t, client, "POST", root+"/revoke", payload, "", 401)
	transport := client.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{cred}
	mtls := &http.Client{Transport: transport, Timeout: 300 * time.Second, CheckRedirect: client.CheckRedirect}
	defer mtls.CloseIdleConnections()
	scopedHTTP(t, mtls, "POST", root+"/revoke", strings.Replace(payload, "{", `{"serial":"26",`, 1), "", 409)
	scopedHTTP(t, mtls, "POST", root+"/revoke", strings.Replace(payload, id.String(), uuid.NewString(), 1), "", 404)
	scopedHTTP(t, mtls, "POST", root+"/revoke", strings.Repeat(" ", (1<<20)+1), "", 413)
	response, _ := scopedHTTP(t, mtls, "POST", root+"/revoke", payload, "", 200)
	var status struct {
		Status     string
		Published  bool
		IssuanceID string
	}
	require.NoError(t, json.Unmarshal(response, &status))
	require.Equal(t, "ok", status.Status)
	require.Equal(t, id.String(), status.IssuanceID)
	require.False(t, status.Published)
	d, err := s.Revocation(id)
	require.NoError(t, err)
	require.Equal(t, first, d.Scope)
	require.Equal(t, 1, d.Request.Reason)
	// A new authenticated request reaches the same decision, independently
	// of any single-use token. It must not append or publish a second one.
	mtls.CloseIdleConnections()
	scopedHTTP(t, mtls, "POST", root+"/revoke", payload, "", http.StatusConflict)
	again, err := s.Revocation(id)
	require.NoError(t, err)
	require.Equal(t, d, again)
	unchanged, err := s.CRLStatus(first)
	require.NoError(t, err)
	require.Equal(t, uint64(1), unchanged.Sequence)
	require.Nil(t, unchanged.Pending)
	// Disconnect the actual readback client after signing. No observer
	// can claim confirmation until all locations have been compared.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	interrupted, err := authority.NewScopedLists(s, g, cat, rules, []authority.RevocationGrant{grant}, time.Hour,
		func(_ context.Context, raw string) ([]byte, error) { return read(cancelled, raw) })
	require.NoError(t, err)
	err = interrupted.Publish(t.Context(), first)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.ErrorIs(t, err, context.Canceled)
	require.NotContains(t, err.Error(), one)
	saved, err := s.CRLStatus(first)
	require.NoError(t, err)
	require.NotNil(t, saved.Pending)
	require.Equal(t, "1", saved.Published.Number)
	require.Equal(t, "2", saved.Pending.Number)
	require.NotZero(t, saved.Staged)
	require.NoError(t, x.Publish(t.Context(), first))
	current, newTag := scopedHTTP(t, client, "GET", one, "", tag, 200)
	require.NotEqual(t, tag, newTag)
	require.Equal(t, saved.Staged, sha256.Sum256(current))
	currentAlias, _ := scopedHTTP(t, client, "GET", alias, "", aliasTag, 200)
	require.Equal(t, current, currentAlias)
	list, err := composite.VerifyIssuerCRL(keys[0].cert.Raw, current, one, time.Now())
	require.NoError(t, err)
	require.Equal(t, "2", list.Number.String())
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Equal(t, "25", list.RevokedCertificateEntries[0].SerialNumber.String())
	still, _ := scopedHTTP(t, client, "GET", three, "", "", 200)
	require.True(t, bytes.Equal(other, still))
	require.NoError(t, cat.Close())
	require.NoError(t, s.Close())
	s, err = registry.Open(dir, cfg)
	require.NoError(t, err)
	g, cat = scopedCatalog(t, s, keys, paths)
	resumed, err := authority.NewScopedLists(s, g, cat, rules, []authority.RevocationGrant{grant}, time.Hour, read)
	require.NoError(t, err)
	require.NoError(t, resumed.Refresh(t.Context(), false))
	for raw, want := range map[string][]byte{one: current, alias: current, three: other} {
		der, err := resumed.Distribution(raw)
		require.NoError(t, err)
		require.Equal(t, want, der)
	}
}

func TestScopedRevokeInputs(t *testing.T) {
	for _, raw := range []string{`{}`, `{"serial":"25","serial":"26","passive":true}`,
		`{"serial":"025","passive":true}`, `{"serial":"25","passive":true}{}`,
		`{"serial":"25","issuanceId":"","passive":true}`, `{"passive":true,"issuanceId":null}`,
		`{"serial":"25","passive":true,"issuer":"other"}`} {
		_, _, err := parseScopedRevoke(strings.NewReader(raw))
		if !errors.Is(err, registry.ErrInvalid) {
			t.Fatal("malformed request accepted")
		}
	}
}

func TestScopedOfflineAndPeriodic(t *testing.T) {
	k := newScopedKey(t, "offline publisher")
	_, _, s := scopedStore(t, k)
	defer func() { require.NoError(t, s.Close()) }()
	p := scopedPath(t, s, k)
	href := "https://lists.example/crl/stable"
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: p, IDP: href})
	require.NoError(t, err)
	g, cat := scopedCatalog(t, s, []scopedKey{k}, []registry.Path{p})
	defer func() { require.NoError(t, cat.Close()) }()
	rule := scopedRule(p, k, ref)
	read := func(ctx context.Context, raw string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return g.DistributionCRL(s, raw)
	}
	_, err = authority.NewScopedLists(s, g, cat, []authority.ListPolicy{rule, rule}, nil, time.Hour, read)
	require.ErrorIs(t, err, registry.ErrConflict)
	other := rule
	other.Policy.Scope.Generation = uuid.New()
	_, err = authority.NewScopedLists(s, g, cat, []authority.ListPolicy{other}, nil, time.Hour, read)
	require.ErrorIs(t, err, registry.ErrInvalid)
	deny := rule
	deny.Policy.Global.PublishCRL = decision.Deny
	denied, err := authority.NewScopedLists(s, g, cat, []authority.ListPolicy{deny}, nil, time.Hour, read)
	require.NoError(t, err)
	require.Error(t, denied.Publish(t.Context(), ref))
	head, err := s.CRLStatus(ref)
	require.NoError(t, err)
	require.Empty(t, head.Reserved)
	x, err := authority.NewScopedLists(s, g, cat, []authority.ListPolicy{rule}, nil, time.Hour, read)
	require.NoError(t, err)
	require.NoError(t, x.Publish(t.Context(), ref))
	// Exercise the existing authority scheduler with a short renewal period
	// and an hour-long list, independently of the integration test timeout.
	cfg := &config.Config{
		DB:  &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "authority.db")},
		CRL: &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}, RenewPeriod: &provisioner.Duration{Duration: time.Second}},
	}
	a, err := authority.NewEmbedded(authority.WithConfig(cfg), authority.WithX509Signer(k.cert, k.key),
		authority.WithX509RootCerts(k.cert), authority.WithScopedLists(x))
	require.NoError(t, err)
	defer func() { require.NoError(t, a.Shutdown()) }()
	require.Eventually(t, func() bool {
		h, err := s.CRLStatus(ref)
		return err == nil && h.Published.Number != "" && h.Published.Number != "1"
	}, 300*time.Second, 50*time.Millisecond)
	_, err = a.GetCertificateRevocationList()
	require.Error(t, err)
	global, err := a.GetDatabase().(*db.DB).GetCRL()
	require.True(t, database.IsErrNotFound(err))
	require.Nil(t, global)
}

func TestScopedProvisionerRevocation(t *testing.T) {
	k := newScopedKey(t, "provisioner CA")
	_, _, s := scopedStore(t, k)
	defer func() { require.NoError(t, s.Close()) }()
	p := scopedPath(t, s, k)
	href := "https://ca.example/crl"
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: p, IDP: href})
	require.NoError(t, err)
	_, id := scopedClientLeaf(t, s, k, p, ref, href)
	profile, err := s.IssuedProfile(id)
	require.NoError(t, err)
	g, cat := scopedCatalog(t, s, []scopedKey{k}, []registry.Path{p})
	defer func() { require.NoError(t, cat.Close()) }()
	grant := authority.RevocationGrant{Token: true, Policy: decision.Policy{
		Scope:  decision.Scope{Protocol: decision.Native, Provisioner: "jwk-one", Population: "all", Generation: p.Generation, Signer: k.alg, Subject: profile},
		Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny},
	}}
	x, err := authority.NewScopedLists(s, g, cat, []authority.ListPolicy{scopedRule(p, k, ref)}, []authority.RevocationGrant{grant}, time.Hour,
		func(_ context.Context, raw string) ([]byte, error) { return g.DistributionCRL(s, raw) })
	require.NoError(t, err)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	prov := &provisioner.JWK{ID: "jwk-one", Type: "JWK", Name: "test", Key: &jose.JSONWebKey{Key: public, KeyID: "one", Algorithm: string(jose.EdDSA), Use: "sig"}}
	cfg := &config.Config{
		DNSNames:        []string{"ca.example"},
		DB:              &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "db")},
		AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{prov}},
		CRL:             &config.CRLConfig{Enabled: true, GenerateOnRevoke: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}},
	}
	a, err := authority.NewEmbedded(authority.WithConfig(cfg), authority.WithX509Signer(k.cert, k.key), authority.WithX509RootCerts(k.cert), authority.WithScopedLists(x))
	require.NoError(t, err)
	defer func() { require.NoError(t, a.Shutdown()) }()
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.EdDSA, Key: private}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "one"))
	require.NoError(t, err)
	token := func(sub string) string {
		now := time.Now().UTC()
		claims, err := json.Marshal(jose.Claims{ID: uuid.NewString(), Issuer: "test", Subject: sub, Audience: []string{"https://ca.example/1.0/revoke"},
			IssuedAt: jose.NewNumericDate(now.Add(time.Second)), NotBefore: jose.NewNumericDate(now.Add(-time.Second)), Expiry: jose.NewNumericDate(now.Add(time.Minute))})
		require.NoError(t, err)
		signed, err := signer.Sign(claims)
		require.NoError(t, err)
		ott, err := signed.CompactSerialize()
		require.NoError(t, err)
		return ott
	}
	ctx := provisioner.NewContextWithMethod(t.Context(), provisioner.RevokeMethod)
	opts := &authority.RevokeOptions{Serial: "25", PassiveOnly: true, OTT: token("26")}
	_, err = a.RevokeScoped(ctx, id, opts)
	require.ErrorIs(t, err, registry.ErrMissing)
	_, err = s.Revocation(id)
	require.ErrorIs(t, err, registry.ErrMissing)
	// The signing handle disappears after startup. A verified provisioner
	// can still record a revocation. No other handle may publish for it.
	require.NoError(t, cat.Retire(p.Generation))
	opts.OTT = token(id.String())
	res, err := a.RevokeScoped(ctx, id, opts)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.True(t, res.Recorded)
	require.False(t, res.Published)
	_, err = a.RevokeScoped(ctx, id, opts)
	require.Error(t, err)
	h, err := s.CRLStatus(ref)
	require.NoError(t, err)
	require.Equal(t, uint64(1), h.Sequence)
	require.Equal(t, uint64(0), h.Published.Covered)
}

func TestScopedHTTPDistribution(t *testing.T) {
	keys := []scopedKey{newScopedKey(t, "first CA"), newScopedKey(t, "third CA")}
	_, _, s := scopedStore(t, keys[0])
	defer func() { require.NoError(t, s.Close()) }()
	paths := []registry.Path{scopedPath(t, s, keys[0]), scopedPath(t, s, keys[1])}
	mux := chi.NewRouter()
	var auth *authority.Authority
	mux.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), auth)))
		})
	})
	Route(mux)
	mux.Route("/1.0", func(r chi.Router) { Route(r) })
	server := httptest.NewUnstartedServer(mux)
	defer server.Close()
	host := server.Listener.Addr().String()
	root := "http://" + host
	var rules []authority.ListPolicy
	urls := []string{root + "/crl/first", root + "/1.0/crl/third"}
	for i, raw := range urls {
		ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: paths[i], IDP: raw})
		require.NoError(t, err)
		rules = append(rules, scopedRule(paths[i], keys[i], ref))
	}
	g, cat := scopedCatalog(t, s, keys, paths)
	defer func() { require.NoError(t, cat.Close()) }()
	client := &http.Client{Timeout: 300 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	read := func(ctx context.Context, raw string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, registry.ErrUncertain
		}
		return io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	}
	x, err := authority.NewScopedLists(s, g, cat, rules, nil, time.Hour, read)
	require.NoError(t, err)
	cfg := &config.Config{DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")}}
	auth, err = authority.NewEmbedded(authority.WithConfig(cfg), authority.WithX509Signer(keys[0].cert, keys[0].key),
		authority.WithX509RootCerts(keys[0].cert), authority.WithScopedLists(x))
	require.NoError(t, err)
	defer func() { require.NoError(t, auth.Shutdown()) }()
	server.Start()
	secure := httptest.NewTLSServer(mux)
	defer secure.Close()
	require.NoError(t, x.Refresh(t.Context(), false))
	scopedHTTP(t, client, "GET", root+"/crl", "", "", 404)
	scopedHTTP(t, client, "GET", root+"/1.0/crl", "", "", 404)
	var tag string
	for i, raw := range urls {
		der, next := scopedHTTP(t, client, "GET", raw, "", tag, 200)
		require.NotEmpty(t, next)
		require.NotEqual(t, tag, next)
		tag = next
		_, err := composite.VerifyIssuerCRL(keys[i].cert.Raw, der, raw, time.Now())
		require.NoError(t, err)
		_, err = composite.VerifyIssuerCRL(keys[1-i].cert.Raw, der, raw, time.Now())
		require.Error(t, err)
		// Keep the authority and path identical, change only the scheme.
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, secure.URL+strings.TrimPrefix(raw, root), nil)
		require.NoError(t, err)
		req.Host = host
		resp, err := secure.Client().Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	}
}
