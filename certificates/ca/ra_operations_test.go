// Copyright 2026 BorealCryptosystems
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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestRAOperations(t *testing.T) {
	for _, backend := range []string{"bbolt", "postgresql", "mysql"} {
		t.Run(backend, func(t *testing.T) { runRA(t, backend, false) })
	}
}

func runRA(t *testing.T, backend string, managed bool) {
	runRAWithProbe(t, backend, managed, nil)
}

type raProbe struct {
	base                   func(net.Listener) context.Context
	arm                    func(dir, id, digest string)
	check                  func(before, after ra.Receipt)
	revoke, repair, rotate bool
	liveStatus             int
	bind                   func(*CA)
}

func runRAWithProbe(t *testing.T, backend string, managed bool, probe *raProbe) {
	dir := ratest.Directory(t)
	cfg, e := config.LoadConfiguration("testdata/ca.json")
	require.NoError(t, e)
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	if backend == "bbolt" {
		cfg.DB = &db.Config{Type: backend, DataSource: filepath.Join(dir, "authority.db")}
	} else {
		prepareRAStore(t, cfg, backend)
	}
	cfg.CRL = &config.CRLConfig{Enabled: true, GenerateOnRevoke: true}
	var f raSite
	if managed {
		cfg.Address = budgetListener(t).Addr().String()
		cfg.InsecureAddress = budgetListener(t).Addr().String()
		cfg.CRL.CacheDuration = &provisioner.Duration{Duration: time.Hour}
		f.first = makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
		f.third = makeTransitionIssuer(t, "three", cfg.InsecureAddress, false)
		f.issuerListenerFixture = transitionSite(t, f.first)
		cfg.AuthorityConfig.AuthorityID = f.config.Site.Authority.String()
	}
	require.NoError(t, cfg.Validate())
	issuer, e := pemutil.ReadCertificate(cfg.IntermediateCert)
	require.NoError(t, e)
	key, e := pemutil.Read(cfg.IntermediateKey, pemutil.WithPassword([]byte(cfg.Password)))
	require.NoError(t, e)
	ca, e := New(cfg, WithQuiet(true), WithLocalStoreInitialization(backend == "bbolt"))
	require.NoError(t, e)
	t.Cleanup(func() {
		if ca != nil {
			require.NoError(t, ca.Stop())
		}
	})
	roots := x509.NewCertPool()
	for _, root := range ca.auth.GetRootCertificates() {
		roots.AddCert(root)
	}
	makePeer := func(serial int64, store bool) tls.Certificate {
		private, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, e)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test RA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, template, issuer, &private.PublicKey, key)
		require.NoError(t, e)
		leaf, e := x509.ParseCertificate(der)
		require.NoError(t, e)
		if store {
			require.NoError(t, ca.auth.GetDatabase().(*db.DB).StoreCertificate(leaf))
		}
		return tls.Certificate{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: private, Leaf: leaf}
	}
	writer := makePeer(765001, true)
	reader := makePeer(765002, true)
	foreign := makePeer(765003, true)
	missing := makePeer(765004, false)
	rotated := makePeer(765005, true)
	root := ca.auth.GetRootCertificates()[0]
	require.NoError(t, ca.Stop())
	ca = nil
	public, signer, e := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, e)
	enc := base64.RawURLEncoding
	scope := ra.Scope{Authority: cfg.AuthorityConfig.AuthorityID, Owner: "tenant-A", Provisioner: "ra-test", Profile: "classic", Issuer: ra.Fingerprint(issuer.Raw)}
	cfg.RAOperations = &config.RAOperationsConfig{
		Origin: "https://127.0.0.1", Witness: filepath.Join(dir, "witness.db"), Provisioner: scope.Provisioner,
		Key:           config.RAPublicKey{Type: "OKP", Curve: "Ed25519", ID: "test-verifier", Algorithm: "EdDSA", X: enc.EncodeToString(public)},
		MaxOperations: 32, MaxConcurrent: 8, MaxTokenSeconds: 120, MaxClockSkewSeconds: 10,
		Grants: []config.RAGrant{
			{Peer: ra.Fingerprint(writer.Leaf.Raw), Owner: scope.Owner, Module: "server", Actions: []string{"ISSUE", "REPLACE", "REKEY", "REVOKE"}},
			{Peer: ra.Fingerprint(reader.Leaf.Raw), Owner: scope.Owner, Module: "server", Actions: []string{"READ"}},
			{Peer: ra.Fingerprint(foreign.Leaf.Raw), Owner: "tenant-B", Module: "server", Actions: []string{"READ"}},
			{Peer: ra.Fingerprint(missing.Leaf.Raw), Owner: scope.Owner, Module: "server", Actions: []string{"READ"}},
		},
	}
	require.NoError(t, cfg.ValidateRAOperations())
	_, e = New(cfg, WithQuiet(true))
	require.Error(t, e)
	require.NoError(t, InitializeRAOperations(cfg))
	genesis, e := os.ReadFile(cfg.RAOperations.Witness)
	require.NoError(t, e)
	require.Error(t, InitializeRAOperations(cfg))
	legacy := *cfg
	legacy.RAOperations = nil
	_, e = New(&legacy, WithQuiet(true))
	require.Error(t, e)
	if managed {
		scope.Issuer = ra.Fingerprint(f.first.cert.Raw)
		f.openTransition(t, cfg, nil)
		f.first.register(t, f.store)
		f.install(t, false)
	}
	var origin string
	start := func() {
		t.Helper()
		opts := []Option{WithQuiet(true)}
		if managed {
			opts = append(opts, WithIssuerService(f.service))
		}
		ca, e = New(cfg, opts...)
		require.NoError(t, e)
		ln, e := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, e)
		origin = "https://" + ln.Addr().String()
		if probe != nil && probe.bind != nil {
			probe.bind(ca)
		}
		service := ca.srv
		if probe != nil {
			service.BaseContext = probe.base
		}
		go func() {
			if err := service.Serve(ln); err != nil && err != http.ErrServerClosed {
				t.Errorf("RA listener: %v", err)
			}
		}()
	}
	start()
	client := func(cert ...tls.Certificate) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: cert, MinVersion: tls.VersionTLS13}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	write, read := client(writer), client(reader)
	name := "module.example.test"
	moduleKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	request := func(k *ecdsa.PrivateKey) ra.Request {
		der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}, k)
		require.NoError(t, e)
		return ra.Request{Module: "server", Action: "ISSUE", CSR: enc.EncodeToString(der)}
	}
	randomID := func() string {
		var b [32]byte
		rand.Read(b[:])
		return enc.EncodeToString(b[:])
	}
	digest := func(id string, r ra.Request) string {
		d, e := scope.Digest(id, r)
		require.NoError(t, e)
		return d
	}
	message := func(method, path, id, d string, body []byte) *http.Request {
		req, e := http.NewRequestWithContext(t.Context(), method, origin+path, bytes.NewReader(body))
		require.NoError(t, e)
		req.Header.Set(ra.IDHeader, id)
		req.Header.Set(ra.ProvisionerHeader, scope.Provisioner)
		req.Header.Set(ra.DigestHeader, d)
		return req
	}
	var markers [][]byte
	post := func(id string, r ra.Request, customize func(map[string]any)) *http.Request {
		d := digest(id, r)
		path := ra.SignPath
		now := time.Now().Unix()
		m := map[string]any{"iss": scope.Provisioner, "sub": name, "iat": now - 1, "nbf": now - 1, "exp": now + 90, "jti": randomID(), "operationID": id, "owner": scope.Owner, "requestSHA256": d}
		if r.Action == "REVOKE" {
			path = ra.RevokePath
			m["sub"] = r.Serial
		} else {
			der, e := enc.DecodeString(r.CSR)
			require.NoError(t, e)
			m["sans"] = []string{name}
			m["cnf"] = map[string]string{"x5rt#S256": ra.Fingerprint(der)}
		}
		m["aud"] = []string{cfg.RAOperations.Origin + path}
		if customize != nil {
			customize(m)
		}
		payload, e := json.Marshal(m)
		require.NoError(t, e)
		signed := enc.EncodeToString([]byte(`{"alg":"EdDSA","kid":"test-verifier","typ":"JWT"}`)) + "." + enc.EncodeToString(payload)
		token := signed + "." + enc.EncodeToString(ed25519.Sign(signer, []byte(signed)))
		body, e := json.Marshal(r)
		require.NoError(t, e)
		req := message("POST", path, id, d, body)
		req.Header.Set("Content-Type", "application/json")
		markers = append(markers, []byte(token), []byte(m["jti"].(string)))
		req.Header.Set("Authorization", "Bearer "+token)
		return req
	}
	get := func(id string, r ra.Request) *http.Request {
		return message("GET", ra.ReadPath, id, digest(id, r), nil)
	}
	send := func(c *http.Client, q *http.Request, status int) ra.Receipt {
		t.Helper()
		res, e := c.Do(q)
		require.NoError(t, e)
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, ra.MaxReceipt+1))
		require.NoError(t, e)
		require.Equal(t, status, res.StatusCode, "%s %s", q.Method, q.URL.Path)
		require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
		require.LessOrEqual(t, len(data), ra.MaxReceipt)
		require.False(t, bytes.Contains(data, []byte("Bearer ")))
		for _, marker := range markers {
			require.False(t, bytes.Contains(data, marker), "credential in response")
		}
		var out ra.Receipt
		if status == 200 || status == 201 || status == 404 {
			require.NoError(t, json.Unmarshal(data, &out))
			if status == 404 {
				require.Equal(t, ra.Receipt{State: "UNKNOWN"}, out)
			} else {
				require.Equal(t, q.Header.Get(ra.IDHeader), out.ID)
				require.Equal(t, q.Header.Get(ra.DigestHeader), out.Digest)
			}
		}
		return out
	}
	defaults := cfg.AuthorityConfig.Template
	expectedName := pkix.Name{
		CommonName:   name,
		Country:      []string{defaults.Country},
		Locality:     []string{defaults.Locality},
		Organization: []string{defaults.Organization},
	}
	expectedDER, e := asn1.Marshal(expectedName.ToRDNSequence())
	require.NoError(t, e)
	submit := func(id string, request ra.Request, customize func(map[string]any)) ra.Receipt {
		t.Helper()
		token := strings.TrimPrefix(post(id, request, customize).Header.Get("Authorization"), "Bearer ")
		writerClient := ra.Submitter{
			Origin:             origin,
			Root:               root,
			Credential:         writer,
			ExpectedSubjectDER: expectedDER,
		}
		receipt, err := writerClient.Submit(t.Context(), scope, id, request, token)
		require.NoError(t, err)
		readerClient := ra.Observer{
			Origin:             origin,
			Root:               root,
			Credential:         reader,
			ExpectedSubjectDER: expectedDER,
		}
		verified, err := readerClient.Observe(t.Context(), scope, id, request, receipt)
		require.NoError(t, err)
		require.NoError(t, readerClient.VerifyReceipt(scope, id, request, verified, receipt))
		require.Equal(t, receipt.Serial, verified.Serial)
		return *receipt
	}
	r := request(moduleKey)
	id := randomID()
	if managed {
		if probe != nil {
			if probe.revoke {
				issued := send(write, post(id, r, nil), 201)
				r = ra.Request{Action: "REVOKE", Module: "server", Serial: issued.Serial, Previous: issued.Leaf, Passive: true, Reason: 5}
				id = randomID()
			}
			probe.arm(dir, id, digest(id, r))
			if probe.liveStatus != 0 {
				receipt := send(write, post(id, r, nil), probe.liveStatus)
				observed := send(read, get(id, r), 200)
				if probe.liveStatus == 200 {
					require.Equal(t, receipt.State, observed.State)
				}
				observer := ra.Observer{Origin: origin, Root: root, Credential: reader, IssuerRoot: f.first.parent, ExpectedSubjectDER: expectedDER}
				require.NoError(t, observer.VerifyReceipt(scope, id, r, &observed, nil))
				probe.check(observed, observed)
				if observed.Rejection == "NOT_APPLIED" {
					next := send(write, post(randomID(), r, nil), 200)
					require.Equal(t, "REVOKED", next.State)
				}
				require.Equal(t, observed.State, send(read, get(id, r), 200).State)
				return
			}
			res, err := write.Do(post(id, r, nil))
			if err == nil {
				require.NoError(t, res.Body.Close())
				require.GreaterOrEqual(t, res.StatusCode, 400)
			}
			before := send(read, get(id, r), 200)
			require.Equal(t, "PENDING", before.State)
			require.Equal(t, before, send(read, get(id, r), 200))
			if probe.rotate {
				f.install(t, true)
			}
			require.NoError(t, ca.Stop())
			ca = nil
			f.restart(t, cfg, probe.repair)
			start()
			observer := ra.Observer{Origin: origin, Root: root, Credential: reader, IssuerRoot: f.first.parent, ExpectedSubjectDER: expectedDER}
			after, err := observer.Observe(t.Context(), scope, id, r, &before)
			require.NoError(t, err)
			probe.check(before, *after)
			if after.State == "ISSUED" {
				require.Equal(t, scope.Issuer, after.Issuer)
				require.Equal(t, enc.EncodeToString(f.first.cert.Raw), after.Chain[1])
			}
			if after.Rejection == "NOT_APPLIED" {
				newDecision := send(write, post(randomID(), r, nil), 200)
				require.Equal(t, "REVOKED", newDecision.State)
				require.Equal(t, r.Serial, newDecision.Serial)
			}
			again, err := observer.Observe(t.Context(), scope, id, r, after)
			require.NoError(t, err)
			require.Equal(t, after.State, again.State)
			send(client(foreign), get(id, r), 404)
			return
		}
		// Drop the first successful HTTP response before reading the receipt.
		res, err := write.Do(post(id, r, nil))
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		require.Equal(t, 201, res.StatusCode)
		f.install(t, true)
		restart := func() {
			t.Helper()
			require.NoError(t, ca.Stop())
			ca = nil
			f.restart(t, cfg, false)
			start()
		}
		restart()
		issued := send(read, get(id, r), 200)
		require.Equal(t, "ISSUED", issued.State)
		require.Equal(t, scope.Issuer, issued.Issuer)
		require.Len(t, issued.Chain, 2)
		require.Equal(t, enc.EncodeToString(f.first.cert.Raw), issued.Chain[1])
		require.Equal(t, issued, send(read, get(id, r), 200))
		send(client(foreign), get(id, r), 404)
		changed := request(moduleKey)
		send(read, get(id, changed), 404)
		verifier := ra.Observer{Origin: origin, Root: root, Credential: reader, IssuerRoot: f.first.parent, ExpectedSubjectDER: expectedDER}
		found, err := verifier.Observe(t.Context(), scope, id, r, nil)
		require.NoError(t, err)
		require.Equal(t, issued, *found)
		unexpected := verifier
		unexpected.IssuerRoot = f.third.parent
		require.Error(t, unexpected.VerifyReceipt(scope, id, r, found, nil))
		old := scope
		scope.Issuer = ra.Fingerprint(f.third.cert.Raw)
		send(write, post(id, changed, nil), 409)
		next := send(write, post(randomID(), changed, nil), 201)
		require.Equal(t, scope.Issuer, next.Issuer)
		require.NotEqual(t, issued.Serial, next.Serial)
		replace := request(moduleKey)
		replace.Action = "REPLACE"
		replace.Previous = issued.Leaf
		replace.Serial = issued.Serial
		renewed := send(write, post(randomID(), replace, nil), 201)
		require.Equal(t, scope.Issuer, renewed.Issuer)
		replace.Action = "REKEY"
		send(write, post(randomID(), replace, nil), 403)
		newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		replace.CSR = request(newKey).CSR
		rid := randomID()
		keyToken := strings.TrimPrefix(post(rid, replace, nil).Header.Get("Authorization"), "Bearer ")
		submitter := ra.Submitter{Origin: origin, Root: root, Credential: writer, IssuerRoot: f.third.parent, ExpectedSubjectDER: expectedDER}
		rekey, err := submitter.Submit(t.Context(), scope, rid, replace, keyToken)
		require.NoError(t, err)
		require.Equal(t, scope.Issuer, rekey.Issuer)
		require.NotEqual(t, renewed.Serial, rekey.Serial)
		scope = old
		rev := ra.Request{Action: "REVOKE", Serial: issued.Serial, Previous: issued.Leaf, Passive: true, Reason: 1, Module: "server"}
		vid := randomID()
		wrong := rev
		wrong.Serial = next.Serial
		send(write, post(vid, wrong, nil), 403)
		revoked := send(write, post(vid, rev, nil), 200)
		require.Equal(t, "REVOKED", revoked.State)
		require.NotNil(t, revoked.CRL)
		require.Equal(t, "LISTED", revoked.CRL.State)
		restart()
		require.Equal(t, issued, send(read, get(id, r), 200))
		verifier.Origin = origin
		observed, err := verifier.Observe(t.Context(), scope, vid, rev, &revoked)
		require.NoError(t, err)
		require.Equal(t, "LISTED", observed.CRL.State)
		require.Equal(t, revoked.CRL.Digest, observed.CRL.Digest)
		require.Equal(t, revoked.CRL.Number, observed.CRL.Number)
		spki, err := x509.MarshalPKIXPublicKey(&moduleKey.PublicKey)
		require.NoError(t, err)
		material, err := identity.ParseSPKI(spki)
		require.NoError(t, err)
		status, err := f.store.KeyStatus(material)
		require.NoError(t, err)
		require.True(t, status.Blocked)
		send(read, get(vid, wrong), 404)
		return
	}
	token := strings.TrimPrefix(post(id, r, nil).Header.Get("Authorization"), "Bearer ")
	writerClient := ra.Submitter{Origin: origin, Root: root, Credential: writer, ExpectedSubjectDER: expectedDER}
	badScope := scope
	badScope.Profile = "composite"
	_, e = writerClient.Submit(t.Context(), badScope, id, r, token)
	require.ErrorIs(t, e, ra.ErrNotSubmitted)
	for _, badToken := range []string{"", token + "\r\n", token + "."} {
		_, e = writerClient.Submit(t.Context(), scope, id, r, badToken)
		require.ErrorIs(t, e, ra.ErrNotSubmitted)
	}
	if mldsa.Supported {
		pqKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}, pqKey)
		require.NoError(t, err)
		unsupported := r
		unsupported.CSR = enc.EncodeToString(der)
		_, err = writerClient.Submit(t.Context(), scope, id, unsupported, token)
		require.ErrorIs(t, err, ra.ErrNotSubmitted)
		body, err := json.Marshal(unsupported)
		require.NoError(t, err)
		q := message("POST", ra.SignPath, id, digest(id, r), body)
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("Authorization", "Bearer "+token)
		send(write, q, 400)
	}
	// A reader credential cannot submit. A non-receipt response is never
	// permission to retry, even when the peer reports authorization failure.
	denied := randomID()
	wrongPeer := writerClient
	wrongPeer.Credential = reader
	_, e = wrongPeer.Submit(t.Context(), scope, denied, r, strings.TrimPrefix(post(denied, r, nil).Header.Get("Authorization"), "Bearer "))
	require.ErrorIs(t, e, ra.ErrSubmissionUnknown)
	send(read, get(denied, r), 404)
	send(read, get(id, r), 404)
	send(client(), get(id, r), 403)
	send(write, get(id, r), 403)
	send(read, post(id, r, nil), 403)
	send(write, post(id, r, func(c map[string]any) { c["aud"] = []string{cfg.RAOperations.Origin + "/sign"} }), 403)
	send(write, post(id, r, func(c map[string]any) { c["exp"] = time.Now().Unix() - 1 }), 403)
	send(read, get(id, r), 404)
	req := get(id, r)
	req.Header.Add(ra.IDHeader, id)
	send(read, req, 400)
	send(read, message("HEAD", ra.ReadPath, id, digest(id, r), nil), 405)
	send(read, message("GET", ra.ReadPath+"?x=1", id, digest(id, r), nil), 400)
	for _, wire := range []string{`{"action":"ISSUE","action":"ISSUE"}`, `{"Action":"ISSUE"}`, `{"unknown":true}`, `{"action":null}`, `{}{}`, string(bytes.Repeat([]byte("x"), ra.MaxRequest+1))} {
		malformed := message("POST", ra.SignPath, id, digest(id, r), []byte(wire))
		malformed.Header.Set("Content-Type", "application/json")
		send(write, malformed, 400)
	}
	otherModule := r
	otherModule.Module = "outside"
	send(write, post(id, otherModule, nil), 403)
	send(write, post(id, r, func(c map[string]any) { c["cnf"] = map[string]string{"x5rt#S256": randomID()} }), 403)
	send(write, post(id, r, func(c map[string]any) { c["exp"] = time.Now().Unix() + 1000 }), 403)
	send(write, post(id, r, func(c map[string]any) { c["owner"] = "tenant-B" }), 403)
	send(write, post(id, r, func(c map[string]any) { c["operationID"] = randomID() }), 403)
	send(write, post(id, r, func(c map[string]any) { c["requestSHA256"] = randomID() }), 403)
	send(read, get(id, r), 404)
	// A dedicated token, even without RA headers, cannot enter the legacy API.
	rawCSR, e := enc.DecodeString(r.CSR)
	require.NoError(t, e)
	dedicated := strings.TrimPrefix(post(id, r, nil).Header.Get("Authorization"), "Bearer ")
	oldBody, e := json.Marshal(map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: rawCSR})), "ott": dedicated})
	require.NoError(t, e)
	for _, path := range []string{"/sign", "/1.0/sign"} {
		q, e := http.NewRequestWithContext(t.Context(), "POST", origin+path, bytes.NewReader(oldBody))
		require.NoError(t, e)
		q.Header.Set("Content-Type", "application/json")
		resp, e := write.Do(q)
		require.NoError(t, e)
		body, e := io.ReadAll(io.LimitReader(resp.Body, ra.MaxReceipt+1))
		require.NoError(t, e)
		require.NoError(t, resp.Body.Close())
		require.Contains(t, []int{401, 403}, resp.StatusCode)
		require.False(t, bytes.Contains(body, []byte(dedicated)))
	}
	send(read, get(id, r), 404)
	// This valid token reaches the native CSR SAN validator. Its refusal must
	// close the reservation, even with a completely fresh token on a duplicate.
	refused := randomID()
	send(write, post(refused, r, func(c map[string]any) { c["sans"] = []string{"other.example.test"} }), 403)
	require.Equal(t, "REJECTED", send(read, get(refused, r), 200).State)
	send(write, post(refused, r, nil), 409)
	jti := randomID()
	issued := submit(id, r, func(c map[string]any) { c["jti"] = jti })
	duplicateJTI := randomID()
	send(write, post(duplicateJTI, r, func(c map[string]any) { c["jti"] = jti }), 409)
	send(read, get(duplicateJTI, r), 404)
	require.Equal(t, "ISSUED", issued.State)
	require.GreaterOrEqual(t, len(issued.Chain), 2)
	require.Equal(t, enc.EncodeToString(issuer.Raw), issued.Chain[1])
	leafDER, e := enc.DecodeString(issued.Chain[0])
	require.NoError(t, e)
	leaf, e := x509.ParseCertificate(leafDER)
	require.NoError(t, e)
	require.NoError(t, leaf.CheckSignatureFrom(issuer))
	require.NoError(t, leaf.VerifyHostname(name))
	require.True(t, moduleKey.PublicKey.Equal(leaf.PublicKey))
	require.Equal(t, issued.Leaf, ra.Fingerprint(leafDER))
	send(write, post(id, r, nil), 409)
	send(write, post(id, request(moduleKey), nil), 409)
	send(client(foreign), get(id, r), 404)
	send(client(missing), get(id, r), 403)
	send(read, message("GET", ra.ReadPath, id, randomID(), nil), 404)
	require.NoError(t, ca.Stop())
	ca = nil
	start()
	require.Equal(t, issued, send(read, get(id, r), 200))
	observer := ra.Observer{Origin: origin, Root: ca.auth.GetRootCertificates()[0], Credential: reader}
	_, e = observer.Observe(t.Context(), scope, id, r, nil)
	require.Error(t, e, "subject defaults require an explicit expected subject")
	require.Equal(t, expectedDER, leaf.RawSubject)
	observer.ExpectedSubjectDER = expectedDER
	verified, e := observer.Observe(t.Context(), scope, id, r, nil)
	require.NoError(t, e)
	require.Equal(t, issued, *verified)
	// A successful HTTP response with an unacceptable subject is still
	// indeterminate for the submitter. Reconcile only by an authorized read.
	unverifiedID := randomID()
	writerClient.Origin = origin
	writerClient.ExpectedSubjectDER = nil
	uncertainToken := strings.TrimPrefix(post(unverifiedID, r, nil).Header.Get("Authorization"), "Bearer ")
	unverified, err := writerClient.Submit(t.Context(), scope, unverifiedID, r, uncertainToken)
	require.ErrorIs(t, err, ra.ErrSubmissionUnknown)
	require.Nil(t, unverified)
	confirmed, err := observer.Observe(t.Context(), scope, unverifiedID, r, nil)
	require.NoError(t, err)
	require.Equal(t, "ISSUED", confirmed.State)

	// Two simultaneous submissions use separate tokens and a single operation.
	concurrent := randomID()
	barrier := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		q := post(concurrent, r, nil)
		go func() {
			<-barrier
			res, e := write.Do(q)
			if e != nil {
				results <- 0
				return
			}
			defer res.Body.Close()
			results <- res.StatusCode
		}()
	}
	close(barrier)
	require.ElementsMatch(t, []int{201, 409}, []int{<-results, <-results})
	require.Equal(t, "ISSUED", send(read, get(concurrent, r), 200).State)
	// The RA deliberately discards a committed response. Only a GET may follow.
	lost := randomID()
	response, e := write.Do(post(lost, r, nil))
	require.NoError(t, e)
	require.Equal(t, 201, response.StatusCode)
	require.NoError(t, response.Body.Close())
	require.NoError(t, ca.Stop())
	ca = nil
	require.Error(t, CloseRAReservation(cfg, lost, scope.Owner, digest(lost, r)))
	start()
	observer.Origin = origin
	found, e := observer.Observe(t.Context(), scope, lost, r, nil)
	require.NoError(t, e)
	require.Equal(t, "ISSUED", found.State)
	require.NotEqual(t, issued.Serial, found.Serial)
	require.Equal(t, "REJECTED", send(read, get(refused, r), 200).State)
	replace := request(moduleKey)
	replace.Action = "REPLACE"
	replace.Previous = issued.Leaf
	replace.Serial = issued.Serial
	historical := replace
	historical.Serial = writer.Leaf.SerialNumber.String()
	historical.Previous = ra.Fingerprint(writer.Leaf.Raw)
	send(write, post(randomID(), historical, nil), 403)
	other := replace
	other.Previous = randomID()
	send(write, post(randomID(), other, nil), 403)
	rid := randomID()
	replaced := submit(rid, replace, nil)
	require.NotEqual(t, issued.Serial, replaced.Serial)
	require.Equal(t, replaced, send(read, get(rid, replace), 200))
	replace.Action = "REKEY"
	send(write, post(randomID(), replace, nil), 403)
	newKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	replace.CSR = request(newKey).CSR
	kid := randomID()
	rekeyed := submit(kid, replace, nil)
	require.NotEqual(t, replaced.Serial, rekeyed.Serial)
	require.Equal(t, rekeyed, send(read, get(kid, replace), 200))
	rev := ra.Request{Action: "REVOKE", Serial: issued.Serial, Previous: issued.Leaf, Passive: true, Reason: 1, Module: "server"}
	native := ca.auth.GetDatabase().(*db.DB)
	priorCRL, e := native.GetCRL()
	require.NoError(t, e)
	vid := randomID()
	send(write, post(vid, rev, func(c map[string]any) { c["sub"] = replaced.Serial }), 403)
	revoked := submit(vid, rev, nil)
	require.Equal(t, "REVOKED", revoked.State)
	require.NotNil(t, revoked.CRL)
	require.Equal(t, "LISTED", revoked.CRL.State)
	currentCRL, e := native.GetCRL()
	require.NoError(t, e)
	require.Equal(t, ra.Fingerprint(currentCRL.DER), revoked.CRL.Digest)
	// Re-present the earlier signed document, then a damaged copy and a
	// freshly signed but expired list. GET must never regenerate any of them.
	require.ErrorIs(t, native.StoreCRL(priorCRL), db.ErrCRLConcurrentWrite)
	// Simulate out-of-band rollback or corruption on this isolated store.
	// The production writer rejects stale numbers, including equal versions.
	injectCRL := func(info *db.CertificateRevocationListInfo) {
		t.Helper()
		data, err := json.Marshal(struct {
			*db.CertificateRevocationListInfo
			Writer string `json:"writer"`
		}{info, "classic"})
		require.NoError(t, err)
		require.NoError(t, native.Set([]byte("x509_crl"), []byte("crl"), data))
	}
	injectCRL(priorCRL)
	require.Equal(t, "NOT_LISTED", send(read, get(vid, rev), 200).CRL.State)
	bad := *currentCRL
	bad.DER = bytes.Clone(currentCRL.DER)
	bad.DER[len(bad.DER)-1] ^= 1
	injectCRL(&bad)
	require.Equal(t, "UNAVAILABLE", send(read, get(vid, rev), 200).CRL.State)
	previousList, e := x509.ParseRevocationList(currentCRL.DER)
	require.NoError(t, e)
	stale := &x509.RevocationList{Number: previousList.Number, ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)}
	for _, ext := range previousList.Extensions {
		if ext.Id.String() == "2.5.29.28" {
			stale.ExtraExtensions = append(stale.ExtraExtensions, ext)
		}
	}
	bad.DER, e = x509.CreateRevocationList(rand.Reader, stale, issuer, key.(crypto.Signer))
	require.NoError(t, e)
	injectCRL(&bad)
	require.Equal(t, "STALE", send(read, get(vid, rev), 200).CRL.State)
	after, e := native.GetCRL()
	require.NoError(t, e)
	require.Equal(t, bad.DER, after.DER)
	injectCRL(currentCRL)
	require.NoError(t, ca.Stop())
	ca = nil
	start()
	observed := send(read, get(vid, rev), 200)
	require.Equal(t, "LISTED", observed.CRL.State)
	require.True(t, reflect.DeepEqual(issued, send(read, get(id, r), 200)))
	send(write, post(randomID(), rev, nil), 409)
	require.NoError(t, ca.Stop())
	ca = nil
	cfg.CRL.Enabled = false
	// One rejection, six issued leaves and one revocation exhaust the quota.
	cfg.RAOperations.MaxOperations = 8
	cfg.RAOperations.MaxConcurrent = 1
	start()
	overflow := randomID()
	send(write, post(overflow, r, nil), 503)
	send(read, get(overflow, r), 404)
	require.Equal(t, issued, send(read, get(id, r), 200))
	// An HTTP 100 response proves the only handler slot is occupied while
	// the server is waiting for a body. Release it with a malformed document.
	func() {
		gate := make(chan struct{})
		trace := &httptrace.ClientTrace{Got100Continue: func() { close(gate) }}
		req := post(overflow, r, nil)
		input, output := io.Pipe()
		defer output.Close()
		req.Body = input
		req.GetBody = nil
		req.ContentLength = 2
		req.Header.Set("Expect", "100-continue")
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		blocked := client(writer)
		blocked.Transport.(*http.Transport).ExpectContinueTimeout = 5 * time.Second
		result := make(chan int, 1)
		go func() {
			resp, err := blocked.Do(req)
			if err != nil {
				result <- 0
				return
			}
			defer resp.Body.Close()
			result <- resp.StatusCode
		}()
		select {
		case <-gate:
		case status := <-result:
			t.Fatalf("upload ended before continuation (%d)", status)
		case <-time.After(10 * time.Second):
			t.Fatal("missing 100 Continue")
		}
		send(read, get(id, r), 503)
		_, err := output.Write([]byte("{}"))
		require.NoError(t, err)
		require.Equal(t, 400, <-result)
	}()
	send(read, get(overflow, r), 404)
	rows, e := ca.auth.GetDatabase().(*db.DB).List(authorityRoleTable)
	require.NoError(t, e)
	require.NotEmpty(t, rows)
	for _, row := range rows {
		for _, marker := range markers {
			require.False(t, bytes.Contains(row.Key, marker) || bytes.Contains(row.Value, marker), "credential in durable role table")
		}
	}
	require.Equal(t, "DISABLED", send(read, get(vid, rev), 200).CRL.State)
	require.NoError(t, ca.auth.GetDatabase().(*db.DB).Revoke(&db.RevokedCertificateInfo{Serial: reader.Leaf.SerialNumber.String(), RevokedAt: time.Now()}))
	send(read, get(id, r), 403)
	require.NoError(t, ca.Stop())
	ca = nil
	// Rotate the reader and replace the active intermediate with a freshly
	// signed certificate under the same root. The original chain is immutable.
	cfg.RAOperations.Grants[1].Peer = ra.Fingerprint(rotated.Leaf.Raw)
	rootKey, e := pemutil.Read("testdata/secrets/root_ca_key", pemutil.WithPassword([]byte(cfg.Password)))
	require.NoError(t, e)
	nextIssuer := *issuer
	nextIssuer.SerialNumber = big.NewInt(765006)
	nextDER, e := x509.CreateCertificate(rand.Reader, &nextIssuer, root, issuer.PublicKey, rootKey)
	require.NoError(t, e)
	cfg.IntermediateCert = filepath.Join(dir, "rotated.crt")
	require.NoError(t, os.WriteFile(cfg.IntermediateCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nextDER}), 0600))
	start()
	require.NotEqual(t, scope.Issuer, ra.Fingerprint(ca.auth.GetIntermediateCertificate().Raw))
	replacementReader := client(rotated)
	require.Equal(t, issued, send(replacementReader, get(id, r), 200))
	observer.Credential = rotated
	observer.Origin = origin
	archived, e := observer.Observe(t.Context(), scope, id, r, &issued)
	require.NoError(t, e)
	require.Equal(t, issued, *archived)
	send(read, get(id, r), 403)
	require.NoError(t, ca.Stop())
	ca = nil
	// Restoring a witness from before issuance must block startup, even
	// though every serialized value in that backup is individually valid.
	latest, e := os.ReadFile(cfg.RAOperations.Witness)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(cfg.RAOperations.Witness, genesis, 0600))
	_, e = New(cfg, WithQuiet(true))
	require.Error(t, e)
	require.NoError(t, os.WriteFile(cfg.RAOperations.Witness, latest, 0600))
	// Corruption or a restored primary generation must not be mistaken for
	// a clean initial state. Restore the original bytes between independent cases.
	for _, key := range []string{"ra1:head", "ra1:o:" + id} {
		store, e := db.OpenForRole(cfg.DB)
		require.NoError(t, e)
		raw, e := store.Get(authorityRoleTable, []byte(key))
		require.NoError(t, e)
		require.NoError(t, store.Set(authorityRoleTable, []byte(key), []byte("{}")))
		require.NoError(t, store.Close())
		_, e = New(cfg, WithQuiet(true))
		require.Error(t, e)
		store, e = db.OpenForRole(cfg.DB)
		require.NoError(t, e)
		require.NoError(t, store.Set(authorityRoleTable, []byte(key), raw))
		require.NoError(t, store.Close())
	}
	require.NoError(t, os.Rename(cfg.RAOperations.Witness, cfg.RAOperations.Witness+".saved"))
	_, e = New(cfg, WithQuiet(true))
	require.Error(t, e)
}
