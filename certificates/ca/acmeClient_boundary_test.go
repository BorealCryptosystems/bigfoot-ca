// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

type clientTransportFunc func(*http.Request) (*http.Response, error)

func (f clientTransportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestACMEClientRejectsSignedPOSTRedirect(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	var forwarded atomic.Int32
	const nonceURL = "https://ca.example/acme/p/new-nonce"
	const orderURL = "https://ca.example/acme/p/new-order"
	client := &ACMEClient{
		Key: key,
		dir: &acmeAPI.Directory{NewNonce: nonceURL, NewOrder: orderURL},
		client: &http.Client{
			CheckRedirect: rejectMTCACMERedirect,
			Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.String() == nonceURL && request.Method == http.MethodGet {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Replay-Nonce": {"test-nonce"}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    request,
					}, nil
				}
				if request.URL.String() == orderURL && request.Method == http.MethodPost {
					return &http.Response{
						StatusCode: http.StatusTemporaryRedirect,
						Header:     http.Header{"Location": {"https://other.example/receive"}},
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    request,
					}, nil
				}
				forwarded.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}),
		},
	}
	if _, err := client.post([]byte(`{"identifiers":[]}`), orderURL, withJWK(client)); err == nil {
		t.Fatal("signed redirect was treated as success")
	}
	if forwarded.Load() != 0 {
		t.Fatal("signed ACME request was forwarded")
	}
}

func TestGetAccountOrdersRejectsUntrustedOriginBeforeSigning(t *testing.T) {
	var requests atomic.Int32
	client := &ACMEClient{
		dirLoc: "https://ca.example/acme/mtc/directory",
		strictResources: true,
		acc: &acme.Account{
			OrdersURL: "https://other.example/acme/mtc/account/1/orders",
		},
		client: &http.Client{
			Transport: clientTransportFunc(func(*http.Request) (*http.Response, error) {
				requests.Add(1)
				return nil, io.EOF
			}),
		},
	}
	if _, err := client.GetAccountOrders(); err == nil {
		t.Fatal("off-origin account orders URL was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("an untrusted account orders URL received a request")
	}
	for _, candidate := range []string{
		"https://ca.example.evil/acme/mtc/account/1/orders",
		"https://user@ca.example/acme/mtc/account/1/orders",
		"http://ca.example/acme/mtc/account/1/orders",
	} {
		if validACMEAccountOrdersURL(candidate) && client.validateResourceURL(candidate) == nil {
			t.Fatalf("unsafe account orders URL accepted: %q", candidate)
		}
	}
	if client.validateResourceURL("https://ca.example/acme/mtc/account/1/orders") != nil {
		t.Fatal("same-origin account orders URL rejected")
	}
	if client.validateResourceURL("https://ca.example/acme/mtc/account/1/orders?cursor=YQ") != nil {
		t.Fatal("same-origin opaque pagination query rejected")
	}
}

func TestParseMTCOrderResponsePreservesReplacement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{
			name: "pending replacement",
			body: `{"id":"order-1","status":"pending","replaces":"AQ.AQ",` +
				`"identifiers":[{"type":"dns","value":"subscriber.example.test"}]}`,
		},
		{
			name:    "invalid JSON",
			body:    `{"id":"order-1","status":"pending","replaces":`,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": {"application/json"}},
				Body:          io.NopCloser(strings.NewReader(tc.body)),
				ContentLength: int64(len(tc.body)),
			}
			order, err := parseMTCOrderResponse(response, 4096)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseMTCOrderResponse error = %v", err)
			}
			if !tc.wantErr && (order.ID != "order-1" || order.Replaces != "AQ.AQ" ||
				order.Status != acme.StatusPending) {
				t.Fatalf("decoded replacement order = %+v", order)
			}
		})
	}
}

func TestACMEClientTimeoutIncludesDirectoryResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		<-r.Context().Done()
	}))
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	_, err = newACMEClientWithKey(server.URL, key,
		WithTransport(http.DefaultTransport), WithTimeout(20*time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("expected directory response timeout, got %v", err)
	}
}

func TestACMEClientRejectsDirectoryRedirect(t *testing.T) {
	var forwarded atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newACMEClientWithKey(server.URL, key,
		WithTransport(http.DefaultTransport)); err == nil {
		t.Fatal("redirect response was accepted as a directory")
	}
	if forwarded.Load() != 0 {
		t.Fatal("ACME client followed a redirect")
	}
}

func TestACMEProblemResponseIsBoundedAndRedacted(t *testing.T) {
	const secret = "secret-in-untrusted-response"
	for _, body := range []string{secret, strings.Repeat("x", (64<<10)+1)} {
		err := readACMEError(io.NopCloser(strings.NewReader(body)))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("untrusted ACME body was accepted or disclosed: %v", err)
		}
	}
}

func TestClientJSONResponseIsBounded(t *testing.T) {
	var value map[string]any
	if err := readJSON(io.NopCloser(strings.NewReader(strings.Repeat("x", int(maxClientResponseBytes)+1))), &value); err == nil {
		t.Fatal("oversized JSON response was accepted")
	}
}
