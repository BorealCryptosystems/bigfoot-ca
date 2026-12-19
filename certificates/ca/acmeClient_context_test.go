// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

func TestGenericACMEContextRejectsBeforeNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	if _, err := NewGenericACMEClientWithContext(ctx, GenericACMEClientConfig{
		DirectoryURL: server.URL + "/directory",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled discovery error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("pre-canceled discovery reached the network")
	}
	if _, err := NewGenericACMEClientWithContext(nil, GenericACMEClientConfig{}); err == nil {
		t.Fatal("nil context accepted")
	}
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	client := &ACMEClient{
		client:          server.Client(),
		dirLoc:          server.URL + "/directory",
		dir:             &api.Directory{NewNonce: server.URL + "/nonce", NewAccount: server.URL + "/account"},
		Key:             key,
		strictResources: true,
	}
	if _, err := client.RegisterGenericACMEAccountContext(ctx, GenericACMERegistration{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled registration error = %v", err)
	}
	if client.registrationState != registrationReady || requests.Load() != 0 {
		t.Fatal("pre-canceled registration changed state or reached network")
	}
}

func TestGenericACMEContextRejectsEveryAccountOperationBeforeNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	client.kid = server.URL + "/account/1"
	client.acc = &acme.Account{Status: acme.StatusValid, OrdersURL: server.URL + "/orders"}
	operations := []struct {
		name string
		run  func() error
	}{
		{"recover", func() error { _, err := client.RecoverExistingACMEAccountContext(ctx); return err }},
		{"read", func() error { _, err := client.GetGenericACMEAccountContext(ctx); return err }},
		{"update", func() error { _, err := client.UpdateGenericACMEAccountContext(ctx, []string{}); return err }},
		{"deactivate", func() error { _, err := client.DeactivateGenericACMEAccountContext(ctx); return err }},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			if err := operation.run(); !errors.Is(err, context.Canceled) {
				t.Fatalf("pre-canceled operation error = %v", err)
			}
		})
	}
	if requests.Load() != 0 || client.acc.Status != acme.StatusValid {
		t.Fatal("pre-canceled account operation reached network or changed state")
	}
}

func TestGenericACMEContextCancelsBlockedNonceBeforeMutation(t *testing.T) {
	var accountPosts atomic.Int32
	nonceStarted := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			nonceStarted <- struct{}{}
			<-r.Context().Done()
		case "/account":
			accountPosts.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.RegisterGenericACMEAccountContext(ctx, GenericACMERegistration{})
		result <- err
	}()
	waitContextTestSignal(t, nonceStarted)
	cancel()
	if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("nonce cancellation error = %v", err)
	}
	if accountPosts.Load() != 0 {
		t.Fatal("registration JWS was sent after nonce cancellation")
	}
	if _, err := client.RegisterGenericACMEAccountContext(context.Background(), GenericACMERegistration{}); err == nil {
		t.Fatal("uncertain account registration was automatically repeated")
	}
}

func TestGenericACMEContextCancelsAfterSignedRequestWithoutReplay(t *testing.T) {
	var accountPosts atomic.Int32
	postStarted := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account":
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("read signed request: %v", err)
			}
			accountPosts.Add(1)
			postStarted <- struct{}{}
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := contextTestAccountClient(t, server)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.RegisterGenericACMEAccountContext(ctx, GenericACMERegistration{})
		result <- err
	}()
	waitContextTestSignal(t, postStarted)
	cancel()
	if err := waitContextTestResult(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("signed request cancellation error = %v", err)
	}
	if accountPosts.Load() != 1 || client.registrationState != registrationUncertain {
		t.Fatalf("POST count = %d, state = %d", accountPosts.Load(), client.registrationState)
	}
	if _, err := client.RegisterGenericACMEAccountContext(context.Background(), GenericACMERegistration{}); err == nil || accountPosts.Load() != 1 {
		t.Fatal("uncertain registration was replayed")
	}
}

func TestGenericACMERecoveryCanReadInactiveAccount(t *testing.T) {
	for _, status := range []acme.Status{acme.StatusDeactivated, acme.StatusRevoked} {
		t.Run(string(status), func(t *testing.T) {
			var requests atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/nonce":
					w.Header().Set("Replay-Nonce", "bm9uY2U")
					w.WriteHeader(http.StatusNoContent)
				case "/account", "/account/1":
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Location", server.URL+"/account/1")
					_, _ = io.WriteString(w, `{"status":"`+string(status)+`","orders":"`+server.URL+`/orders"}`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			client := contextTestAccountClient(t, server)
			client.dir.NewOrder = server.URL + "/order"
			client.dir.KeyChange = server.URL + "/key-change"
			client.dir.RevokeCert = server.URL + "/revoke"
			account, err := client.RecoverExistingACMEAccountContext(context.Background())
			if err != nil || account.Status != status {
				t.Fatalf("recovered account = %#v, err = %v", account, err)
			}
			readBack, err := client.GetGenericACMEAccountContext(context.Background())
			if err != nil || readBack.Status != status {
				t.Fatalf("read inactive account = %#v, err = %v", readBack, err)
			}
			before := requests.Load()
			if _, err := client.UpdateGenericACMEAccountContext(context.Background(), []string{}); err == nil || requests.Load() != before {
				t.Fatal("inactive account was updated")
			}
			if _, err := client.DeactivateGenericACMEAccountContext(context.Background()); err == nil || requests.Load() != before {
				t.Fatal("inactive account was deactivated again")
			}
			if _, err := client.NewOrder([]byte(`{"identifiers":[]}`)); err == nil || requests.Load() != before {
				t.Fatal("inactive account created an order")
			}
			if err := client.RevokeCertificate(&x509.Certificate{Raw: []byte{1, 2, 3}}, nil); err == nil || requests.Load() != before {
				t.Fatal("inactive account requested revocation")
			}
			newKey, err := newACMEAccountKey("ES256")
			if err != nil {
				t.Fatal(err)
			}
			if err := client.RotateAccountKeyWithKey(newKey); err == nil || requests.Load() != before {
				t.Fatal("inactive account requested key rollover")
			}
		})
	}
}

func contextTestAccountClient(t *testing.T, server *httptest.Server) *ACMEClient {
	t.Helper()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	return &ACMEClient{
		client:          server.Client(),
		dirLoc:          server.URL + "/directory",
		dir:             &api.Directory{NewNonce: server.URL + "/nonce", NewAccount: server.URL + "/account"},
		Key:             key,
		strictResources: true,
	}
}

func waitContextTestSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for request")
	}
}

func waitContextTestResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for canceled request")
		return nil
	}
}
