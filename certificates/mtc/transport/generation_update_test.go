// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// The wrapper observes reads on the real HTTPS response; it does not supply
// synthetic protocol data or replace the update service.
type observedGenerationBody struct {
	io.ReadCloser
	reads int
}

func (body *observedGenerationBody) Read(data []byte) (int, error) {
	body.reads++
	return body.ReadCloser.Read(data)
}

// This exercises the real publication handler, SDK validator, two real nosql
// domains per participant and verifying mTLS. No business service is simulated.
func TestGenerationUpdateMutualTLS(t *testing.T) {
	pool, serverCert, allowed, denied := testTLS(t)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	document, payload, approval, local, delegated := generationTransportDocument(t, origin, serverCert.Leaf)
	source := generationTransportStore(t, document.Instance)
	destination := generationTransportStore(t, document.Instance)
	prepared, err := source.PrepareGenerationForPublication(t.Context(), payload, approval, local, serverCert.Certificate[0], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.ApplyGeneration(t.Context(), prepared, time.Now()); err != nil {
		t.Fatal(err)
	}
	service := GenerationService{Origin: origin, CertificateDER: serverCert.Certificate[0], MaxResponseBytes: 1 << 20}
	handler, err := NewPrivateGenerationTrustUpdateHandler(source, service, sha256.Sum256(allowed.Certificate[0]),
		Limits{MaxBodyBytes: 1 << 20, MaxConcurrent: 4})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise cancellation after successful authorization and reception of
	// headers, independently of the HTTP client's longer request deadline.
	var pause atomic.Bool
	releaseBody := make(chan struct{})
	bodyCanceled := make(chan struct{}, 1)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		if pause.Load() {
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				select {
				case bodyCanceled <- struct{}{}:
				default:
				}
			case <-releaseBody:
			}
		}
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	newRPC := func(cert tls.Certificate, max int64) *Client {
		rpc, err := NewClient(origin, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert},
			ClientSessionCache: tls.NewLRUClientSessionCache(2)},
			ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 1 << 20, MaxResponseBytes: max})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rpc.http.CloseIdleConnections)
		return rpc
	}
	client := GenerationUpdateClient{RPC: newRPC(allowed, 1<<20), Store: destination}
	pinRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/internal/mtc/trust/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	pinResponse, err := client.RPC.http.Do(pinRequest)
	if err != nil {
		t.Fatal(err)
	}
	observed := &observedGenerationBody{ReadCloser: pinResponse.Body}
	pinResponse.Body = observed
	wrongPin := approval
	wrongPin.ServiceSPKI[0] ^= 1
	if _, err := destination.PrepareDelegatedGeneration(t.Context(), pinResponse, wrongPin, delegated, time.Now(), 1<<20); err == nil || observed.reads != 0 {
		t.Fatal("peer binding occurred after reading JSON", err, observed.reads)
	}
	wrongReader := GenerationUpdateClient{RPC: newRPC(denied, 1<<20), Store: destination}
	if _, err := wrongReader.Fetch(t.Context(), approval, delegated); !errors.Is(err, ErrRemote) {
		t.Fatal("unapproved reader accepted", err)
	}
	for name, mutate := range map[string]func(*truststate.TrustTransitionApproval){
		"SPKI":    func(a *truststate.TrustTransitionApproval) { a.ServiceSPKI[0] ^= 1 },
		"digest":  func(a *truststate.TrustTransitionApproval) { a.Digest[0] ^= 1 },
		"version": func(a *truststate.TrustTransitionApproval) { a.PolicyVersion++ },
		"origin":  func(a *truststate.TrustTransitionApproval) { a.Validation.Origin = "https://other.example.test" },
		"role":    func(a *truststate.TrustTransitionApproval) { a.Validation.Role = "reader" },
		"mode":    func(a *truststate.TrustTransitionApproval) { a.Validation.Mode = "local" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := approval
			mutate(&bad)
			if _, err := client.Fetch(t.Context(), bad, delegated); err == nil {
				t.Fatal("unapproved transition accepted")
			}
		})
	}
	tooSmall := GenerationUpdateClient{RPC: newRPC(allowed, 16), Store: destination}
	if _, err := tooSmall.Fetch(t.Context(), approval, delegated); !errors.Is(err, truststate.ErrLimit) {
		t.Fatal("response bound", err)
	}
	if _, err := client.Fetch(t.Context(), approval, nil); err == nil {
		t.Fatal("destination reference proofs omitted")
	}
	prepared, err = client.Fetch(t.Context(), approval, delegated)
	if err != nil {
		t.Fatal("real delegated preparation", err)
	}
	if _, err := destination.ReadGeneration(t.Context(), time.Now()); !errors.Is(err, truststate.ErrGenerationUninitialized) {
		t.Fatal("fetch installed state", err)
	}
	var reused atomic.Bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }})
	if _, err := client.Fetch(ctx, approval, delegated); err != nil || !reused.Load() {
		t.Fatal("reused TLS connection", err, reused.Load())
	}
	client.RPC.http.CloseIdleConnections()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/internal/mtc/trust/state", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.RPC.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resumed := response.TLS != nil && response.TLS.DidResume
	if _, err := destination.PrepareDelegatedGeneration(t.Context(), response, approval, delegated, time.Now(), 1<<20); err != nil || !resumed {
		t.Fatal("actual resumed TLS session not validated", err, resumed)
	}
	pause.Store(true)
	defer close(releaseBody)
	slow, err := client.RPC.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	finished := make(chan error, 1)
	go func() {
		_, readErr := destination.PrepareDelegatedGeneration(short, slow, approval, delegated, time.Now(), 1<<20)
		finished <- readErr
	}()
	// The server never releases the body on success. Bound a broken client
	// independently of the performance of the runner.
	select {
	case err = <-finished:
	case <-short.Done():
		// The read must return while the peer is still holding the body.
		select {
		case err = <-finished:
		case <-time.After(3 * time.Second):
			t.Fatal("response body did not close after cancellation")
		}
	}
	pause.Store(false)
	select {
	case <-bodyCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not observe cancellation of the blocked response")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled response: %v", err)
	}
	if _, err := destination.ApplyGeneration(t.Context(), prepared, time.Now()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := destination.ReadGeneration(t.Context(), time.Now())
	if err != nil || snapshot.Digest != approval.Digest || len(snapshot.Document.Logs[0].Retained) != 1 {
		t.Fatal("installed generation", err)
	}
	if _, err := client.Fetch(t.Context(), approval, nil); err != nil {
		t.Fatal("exact current generation", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Fetch(cancelled, approval, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation diagnostic", err)
	}
	for _, suffix := range []string{"?x=1", "?"} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/internal/mtc/trust/state"+suffix, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.RPC.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusNotFound {
			t.Fatal("query accepted", response.StatusCode)
		}
	}
}

func TestGenerationUpdateServiceKeyBinding(t *testing.T) {
	pool, original, allowed, _ := testTLS(t)
	// Renew the leaf using exactly the same SPKI, explicitly trusted for this
	// isolated endpoint. The private key stays in this test's memory.
	leaf := *original.Leaf
	leaf.SerialNumber = big.NewInt(90)
	leaf.AuthorityKeyId = nil
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, leaf.PublicKey, original.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	renewedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(renewedLeaf)
	renewed := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: original.PrivateKey, Leaf: renewedLeaf}
	_, changed, _, _ := testTLS(t)
	pool.AddCert(changed.Leaf)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	document, payload, approval, local, delegated := generationTransportDocument(t, origin, original.Leaf)
	source := generationTransportStore(t, document.Instance)
	destination := generationTransportStore(t, document.Instance)
	prepared, err := source.PrepareGenerationForPublication(t.Context(), payload, approval, local, original.Certificate[0], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.ApplyGeneration(t.Context(), prepared, time.Now()); err != nil {
		t.Fatal(err)
	}
	handler, err := NewPrivateGenerationTrustUpdateHandler(source, GenerationService{Origin: origin,
		CertificateDER: renewed.Certificate[0], MaxResponseBytes: 1 << 20}, sha256.Sum256(allowed.Certificate[0]), Limits{MaxBodyBytes: 1 << 20, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	var active atomic.Pointer[tls.Certificate]
	active.Store(&renewed)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*active.Load()},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, nil
		}}
	server.StartTLS()
	defer server.Close()
	rpc, err := NewClient(origin, &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{allowed}},
		ClientOptions{Timeout: 300 * time.Second, MaxRequestBytes: 1 << 20, MaxResponseBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer rpc.http.CloseIdleConnections()
	client := GenerationUpdateClient{RPC: rpc, Store: destination}
	if _, err := client.Fetch(t.Context(), approval, delegated); err != nil {
		t.Fatal("same-SPKI renewal refused", err)
	}
	rpc.http.CloseIdleConnections()
	active.Store(&changed)
	if _, err := client.Fetch(t.Context(), approval, delegated); !errors.Is(err, truststate.ErrState) {
		t.Fatal("changed-SPKI peer accepted or TLS fixture failed", err)
	}
	if _, err := source.PublicationSnapshot(t.Context(), origin, sha256.Sum256(changed.Leaf.RawSubjectPublicKeyInfo), time.Now()); err == nil {
		t.Fatal("new service key published old assurance")
	}
}
