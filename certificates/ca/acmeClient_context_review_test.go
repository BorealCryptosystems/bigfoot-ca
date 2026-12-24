// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

type contextTestBody struct {
	io.Reader
	closed *bool
}

func (body *contextTestBody) Close() error {
	*body.closed = true
	return nil
}

func TestGenericACMENonceProblemDoesNotExposeRemoteDetail(t *testing.T) {
	const marker = "remote-secret-marker"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nonce" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:badNonce","detail":"`+marker+`"}`)
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	_, err := client.GetNonceContext(context.Background())
	var problem *GenericACMEProblemError
	if !errors.As(err, &problem) || problem.HTTPStatus != http.StatusBadRequest ||
		strings.Contains(err.Error(), marker) {
		t.Fatalf("nonce problem = %v", err)
	}
}

func TestGenericACMEContextStopsWaitingForAccountLock(t *testing.T) {
	client := new(ACMEClient)
	client.accountOperationMu.Lock()
	defer client.accountOperationMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.GetGenericACMEAccountContext(ctx)
		result <- err
	}()
	cancel()
	if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("lock cancellation error = %v", err)
	}
}

func TestGenericACMEContextDeadlineBeforeNonce(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := client.GetNonceContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("pre-dispatch nonce deadline error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("a request was sent with an expired context")
	}
}

func TestGenericACMEContextDeadlineDuringNonce(t *testing.T) {
	instance, listener, directory := budgetACMEAuthority(t)
	var requests atomic.Int32
	var mutations atomic.Int32
	started := make(chan time.Time, 1)
	stopped := make(chan struct{})
	release := make(chan struct{})
	handler := instance.acmeSrv.Handler
	instance.acmeSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mutations.Add(1)
		}
		if r.URL.Path == "/acme/budget/new-nonce" && requests.Add(1) == 2 {
			started <- time.Now()
			select {
			case <-r.Context().Done():
				close(stopped)
			case <-release:
			}
			return
		}
		handler.ServeHTTP(w, r)
	})
	roots := serveBudgetListener(t, instance, instance.acmeSrv, listener)
	defer close(release)
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewGenericACMEClientWithContext(t.Context(), GenericACMEClientConfig{
		DirectoryURL: directory,
		RootCAs:      roots,
		AccountKey:   key,
		Timeout:      defaultRequestTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.client.CloseIdleConnections()
	// Complete real directory and nonce requests before starting the short
	// deadline. The measured request must reach the CA while still active.
	if nonce, err := client.GetNonceContext(t.Context()); err != nil || nonce == "" || requests.Load() != 1 {
		t.Fatalf("nonce warmup failed: %v, requests=%d", err, requests.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("missing caller deadline")
	}
	send := time.Now()
	_, err = client.GetNonceContext(ctx)
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("in-flight nonce deadline: context=%v error=%v", ctx.Err(), err)
	}
	select {
	case received := <-started:
		if !received.Before(deadline) {
			t.Fatal("nonce request arrived after the deadline")
		}
		t.Logf("GET nonce dispatch=%s expiry=%s", received.Sub(send), time.Since(send))
	default:
		t.Fatal("nonce deadline elapsed before the CA received the request")
	}
	waitContextTestSignal(t, stopped)
	if requests.Load() != 2 || mutations.Load() != 0 {
		t.Fatalf("nonce requests=%d, unexpected mutations=%d", requests.Load(), mutations.Load())
	}
}

func TestGenericACMEContextCancelsDirectoryBodyRead(t *testing.T) {
	headersSent := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"newNonce":"`)
		w.(http.Flusher).Flush()
		headersSent <- struct{}{}
		<-r.Context().Done()
	}))
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := NewGenericACMEClientWithContext(ctx, GenericACMEClientConfig{
			DirectoryURL: server.URL + "/directory",
			AccountKey:   key,
			RootCAs:      roots,
			Timeout:      time.Second,
		})
		result <- err
	}()
	waitContextTestSignal(t, headersSent)
	cancel()
	if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("directory body cancellation error = %v", err)
	}
}

func TestGenericACMEJSONCancellationAtEOF(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		problem bool
	}{
		{name: "truncated directory", body: `{"newNonce":"`},
		{name: "complete directory", body: `{"newNonce":"https://ca.example/nonce"}`},
		{name: "truncated problem", body: `{"type":"urn:ietf:params:acme:error:badNonce"`, problem: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reader, writer := io.Pipe()
			defer reader.Close()
			done := make(chan error, 1)
			go func() {
				_, err := io.WriteString(writer, tc.body)
				// A clean EOF can win the transport race with cancellation.
				cancel()
				done <- errors.Join(err, writer.Close())
			}()
			closed := false
			resp := &http.Response{
				Request: httptest.NewRequestWithContext(ctx, http.MethodGet, "/directory", nil),
				Header:  make(http.Header),
				Body:    &contextTestBody{Reader: reader, closed: &closed},
			}
			var err error
			var dir api.Directory
			if tc.problem {
				resp.StatusCode = http.StatusBadRequest
				resp.Header.Set("Content-Type", "application/problem+json")
				err = new(ACMEClient).readGenericACMEProblem(resp)
			} else {
				resp.Header.Set("Content-Type", "application/json")
				err = readStrictACMEJSON(resp, &dir)
			}
			if !closed || !errors.Is(err, context.Canceled) || dir.NewNonce != "" {
				t.Fatalf("canceled response: closed=%t, decoded=%t, err=%v", closed, dir.NewNonce != "", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGenericACMEJSONReadContext(t *testing.T) {
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		body string
		want error
	}{
		{name: "deadline", ctx: expired, body: `{}`, want: context.DeadlineExceeded},
		{name: "active", ctx: t.Context(), body: `{}`},
		{name: "no request", body: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				Header: http.Header{"Content-Type": {"application/json"}},
				Body:   io.NopCloser(strings.NewReader(tc.body)),
			}
			if tc.ctx != nil {
				resp.Request = httptest.NewRequestWithContext(tc.ctx, http.MethodGet, "/directory", nil)
			}
			if err := readStrictACMEJSON(resp, &api.Directory{}); !errors.Is(err, tc.want) {
				t.Fatalf("read error = %v, want %v", err, tc.want)
			}
		})
	}
	resp := &http.Response{
		Request: httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/directory", nil),
		Header:  http.Header{"Content-Type": {"application/json"}},
		Body:    io.NopCloser(strings.NewReader(`{"newNonce":"`)),
	}
	if err := readStrictACMEJSON(resp, &api.Directory{}); err == nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("truncated JSON on a live request returned %v", err)
	}
}

func TestGenericACMEContextCancelsProblemBodyRead(t *testing.T) {
	headersSent := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:badNonce"`)
		w.(http.Flusher).Flush()
		headersSent <- struct{}{}
		<-r.Context().Done()
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.GetNonceContext(ctx)
		result <- err
	}()
	waitContextTestSignal(t, headersSent)
	cancel()
	if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("problem body cancellation error = %v", err)
	}
}

func TestGenericACMENonceClosesBody(t *testing.T) {
	closed := false
	client := &ACMEClient{
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     http.Header{"Replay-Nonce": {"bm9uY2U"}},
				Body:       &contextTestBody{Reader: strings.NewReader(""), closed: &closed},
				Request:    request,
			}, nil
		})},
		dirLoc:          "https://ca.example/directory",
		dir:             &api.Directory{NewNonce: "https://ca.example/nonce"},
		strictResources: true,
	}
	if _, err := client.GetNonceContext(context.Background()); err != nil || !closed {
		t.Fatalf("nonce error = %v, body closed = %v", err, closed)
	}
}

func TestGenericACMECancelBetweenNonceAndPOST(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var posts atomic.Int32
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	client := &ACMEClient{
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method == http.MethodPost {
				posts.Add(1)
				return nil, errors.New("POST was sent after cancellation")
			}
			cancel()
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     http.Header{"Replay-Nonce": {"bm9uY2U"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    request,
			}, nil
		})},
		dirLoc:          "https://ca.example/directory",
		dir:             &api.Directory{NewNonce: "https://ca.example/nonce", NewAccount: "https://ca.example/account"},
		Key:             key,
		strictResources: true,
	}
	if _, err := client.postWithAcceptContext(ctx, []byte(`{}`), client.dir.NewAccount, "application/json", withJWK(client)); err == nil {
		t.Fatal("canceled request returned success")
	}
	if posts.Load() != 0 {
		t.Fatal("signed POST reached transport after nonce cancellation")
	}
}

func TestGenericACMEConcurrentRegistrationContextWaitsWithoutReplay(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRequest := func() { releaseOnce.Do(func() { close(release) }) }
	var posts atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account":
			posts.Add(1)
			started <- struct{}{}
			<-release
			w.Header().Set("Location", server.URL+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"status":"valid","orders":"`+server.URL+`/orders"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer func() {
		releaseRequest()
		server.Close()
	}()
	client := contextTestAccountClient(t, server)
	first := make(chan error, 1)
	go func() {
		_, err := client.RegisterGenericACMEAccountContext(context.Background(), GenericACMERegistration{})
		first <- err
	}()
	waitContextTestSignal(t, started)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.RegisterGenericACMEAccountContext(ctx, GenericACMERegistration{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("concurrent registration error = %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("registration POST count = %d", posts.Load())
	}
	releaseRequest()
	if err := waitContextTestResult(t, first); err != nil || posts.Load() != 1 {
		t.Fatalf("first registration error = %v, POST count = %d", err, posts.Load())
	}
}

func TestGenericACMEAccountMutationCancellationKeepsLocalState(t *testing.T) {
	for _, operation := range []string{"update", "deactivate"} {
		t.Run(operation, func(t *testing.T) {
			started := make(chan struct{}, 1)
			var posts atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/nonce":
					w.Header().Set("Replay-Nonce", "bm9uY2U")
					w.WriteHeader(http.StatusNoContent)
				case "/account/1":
					_, _ = io.Copy(io.Discard, r.Body)
					posts.Add(1)
					started <- struct{}{}
					<-r.Context().Done()
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			client := contextTestAccountClient(t, server)
			client.kid = server.URL + "/account/1"
			client.acc = &acme.Account{
				Status:    acme.StatusValid,
				Contact:   []string{"mailto:original@example.org"},
				OrdersURL: server.URL + "/orders",
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				var err error
				if operation == "update" {
					_, err = client.UpdateGenericACMEAccountContext(ctx, []string{})
				} else {
					_, err = client.DeactivateGenericACMEAccountContext(ctx)
				}
				result <- err
			}()
			waitContextTestSignal(t, started)
			cancel()
			if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled %s error = %v", operation, err)
			}
			if posts.Load() != 1 || client.acc.Status != acme.StatusValid ||
				len(client.acc.Contact) != 1 || client.acc.Contact[0] != "mailto:original@example.org" {
				t.Fatalf("canceled %s changed selected account or replayed", operation)
			}
		})
	}
}
