// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestStrictFinalizeOrderReportsUncertainResponse(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const finalizeURL = "https://ca.example/acme/finalize/1"
	client := &ACMEClient{
		Key:             key,
		kid:             "https://ca.example/acme/account/1",
		dirLoc:          "https://ca.example/acme/directory",
		dir:             &acmeAPI.Directory{NewNonce: "https://ca.example/acme/new-nonce"},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != finalizeURL {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":`)),
				Request:    request,
			}, nil
		})},
	}
	err = client.FinalizeOrder(finalizeURL, &x509.CertificateRequest{Raw: []byte{0x30, 0x00}})
	var uncertain *ACMEMutationOutcomeUncertainError
	if !errors.As(err, &uncertain) {
		t.Fatalf("unusable finalize response was treated as certain: %v", err)
	}
}

func TestStrictRevokeCertificateRejectsUnconfirmedSuccess(t *testing.T) {
	cert, err := pemutil.ReadCertificate("../authority/testdata/certs/foo.crt")
	if err != nil {
		t.Fatal(err)
	}
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const revokeURL = "https://ca.example/acme/revoke-cert"
	client := &ACMEClient{
		Key:             key,
		kid:             "https://ca.example/acme/account/1",
		dirLoc:          "https://ca.example/acme/directory",
		dir:             &acmeAPI.Directory{NewNonce: "https://ca.example/acme/new-nonce", RevokeCert: revokeURL},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != revokeURL {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusAccepted,
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    request,
			}, nil
		})},
	}
	err = client.RevokeCertificate(cert, nil)
	var uncertain *ACMEMutationOutcomeUncertainError
	if !errors.As(err, &uncertain) {
		t.Fatalf("unconfirmed revocation was treated as certain: %v", err)
	}
}

func TestNewOrderReportsOnlyValidatedLocationOnUnusableResponse(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const nonceURL = "https://ca.example/acme/new-nonce"
	const newOrderURL = "https://ca.example/acme/new-order"
	for _, sample := range []struct {
		name     string
		status   int
		location []string
		wantURL  string
		body     string
	}{
		{"malformed body", http.StatusCreated, []string{"../orders/1?token=%2F"}, "https://ca.example/orders/1?token=%2F", `{"status":`},
		{"wrong success status", http.StatusOK, []string{"https://ca.example/orders/1"}, "https://ca.example/orders/1", `{"status":`},
		{"foreign location", http.StatusCreated, []string{"https://foreign.example/orders/1"}, "", `{"status":"pending","identifiers":[{"type":"dns","value":"example.test"}],"finalize":"https://ca.example/finalize/1"}`},
		{"duplicate location", http.StatusCreated, []string{"https://ca.example/orders/1", "https://ca.example/orders/2"}, "", `{"status":"pending","identifiers":[{"type":"dns","value":"example.test"}],"finalize":"https://ca.example/finalize/1"}`},
		{"missing location", http.StatusCreated, nil, "", `{"status":"pending","identifiers":[{"type":"dns","value":"example.test"}],"finalize":"https://ca.example/finalize/1"}`},
		{"malformed rejection", http.StatusBadRequest, nil, "", `<html>proxy error</html>`},
		{"overload", http.StatusTooManyRequests, nil, "", `{"type":"urn:ietf:params:acme:error:rateLimited"}`},
		{"server error", http.StatusInternalServerError, nil, "", `{"type":"urn:ietf:params:acme:error:serverInternal"}`},
	} {
		t.Run(sample.name, func(t *testing.T) {
			client := &ACMEClient{
				Key:    key,
				kid:    "https://ca.example/acme/account/1",
				dirLoc: "https://ca.example/acme/directory",
				dir: &acmeAPI.Directory{
					NewNonce: nonceURL,
					NewOrder: newOrderURL,
				},
				strictResources: true,
				client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
					if request.URL.String() == nonceURL {
						return &http.Response{
							StatusCode: http.StatusNoContent,
							Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
							Body:       io.NopCloser(strings.NewReader("")),
							Request:    request,
						}, nil
					}
					return &http.Response{
						StatusCode: sample.status,
						Header: http.Header{
							"Content-Type": {"application/json"},
							"Location":     sample.location,
						},
						Body:    io.NopCloser(strings.NewReader(sample.body)),
						Request: request,
					}, nil
				})},
			}
			_, err := client.NewOrder([]byte(`{"identifiers":[]}`))
			var uncertain *ACMEOrderCreationUncertainError
			if !errors.As(err, &uncertain) || uncertain.OrderURL != sample.wantURL {
				t.Fatalf("validated Location lost: %v, %#v", err, uncertain)
			}
		})
	}
}

func TestStrictGetOrderUsesRequestedURLNotBodyID(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const orderURL = "https://ca.example/acme/orders/1?cursor=%2F"
	client := &ACMEClient{
		Key:             key,
		kid:             "https://ca.example/acme/account/1",
		dirLoc:          "https://ca.example/acme/directory",
		dir:             &acmeAPI.Directory{NewNonce: "https://ca.example/acme/new-nonce"},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != orderURL {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{"id":"https://foreign.example/order/9",` +
					`"status":"processing","identifiers":[{"type":"dns","value":"example.test"}],` +
					`"finalize":"https://ca.example/acme/finalize/1"}`)),
				Request: request,
			}, nil
		})},
	}
	order, err := client.GetOrder(orderURL)
	if err != nil || order.ID != orderURL {
		t.Fatalf("order body id became authoritative: %v, %#v", err, order)
	}
}

func TestStrictNewOrderDistinguishesPreflightFromTransportUncertainty(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	client := &ACMEClient{
		Key:             key,
		kid:             "https://ca.example/acme/account/1",
		dirLoc:          "https://ca.example/acme/directory",
		dir:             &acmeAPI.Directory{NewNonce: "https://ca.example/acme/new-nonce", NewOrder: "https://ca.example/acme/new-order"},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method == http.MethodGet {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return nil, io.EOF
		})},
	}
	_, err = client.NewOrder([]byte(`{"identifiers":[]}`))
	var uncertain *ACMEOrderCreationUncertainError
	if !errors.As(err, &uncertain) || uncertain.OrderURL != "" {
		t.Fatalf("transport loss was not uncertain: %v", err)
	}
	client.dir.NewOrder = "https://foreign.example/acme/new-order"
	_, err = client.NewOrder([]byte(`{"identifiers":[]}`))
	uncertain = nil
	if err == nil || errors.As(err, &uncertain) {
		t.Fatalf("preflight rejection was mistaken for a sent order: %v", err)
	}
}

func TestStrictGetChallengeRejectsBodyURLMismatch(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	const challengeURL = "https://ca.example/acme/challenge/1"
	client := &ACMEClient{
		Key:             key,
		kid:             "https://ca.example/acme/account/1",
		dirLoc:          "https://ca.example/acme/directory",
		dir:             &acmeAPI.Directory{NewNonce: "https://ca.example/acme/new-nonce"},
		strictResources: true,
		client: &http.Client{Transport: clientTransportFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.String() != challengeURL {
				return &http.Response{
					StatusCode: http.StatusNoContent,
					Header:     http.Header{"Replay-Nonce": {"dGVzdA"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{"type":"http-01","status":"pending",` +
					`"url":"https://ca.example/acme/challenge/2"}`)),
				Request: request,
			}, nil
		})},
	}
	if _, err := client.GetChallenge(challengeURL); err == nil {
		t.Fatal("response for another challenge was accepted")
	}
	err = client.ValidateChallenge(challengeURL)
	var uncertain *ACMEMutationOutcomeUncertainError
	if !errors.As(err, &uncertain) {
		t.Fatalf("mutating challenge response was treated as certain: %v", err)
	}
}

func TestValidateACMEResourceURL(t *testing.T) {
	const directory = "https://ca.example/acme/directory"
	for _, candidate := range []string{
		"http://ca.example/acme/order/1",
		"https://other.example/acme/order/1",
		"https://ca.example.evil/acme/order/1",
		"https://user@ca.example/acme/order/1",
		"https://ca.example/acme/order/1#fragment",
		"https://ca.example:444/acme/order/1",
		"//ca.example/acme/order/1",
	} {
		if err := validateACMEResourceURL(directory, candidate); err == nil {
			t.Errorf("unsafe ACME resource URL accepted: %q", candidate)
		}
	}
	for _, candidate := range []string{
		"https://ca.example/acme/order/1",
		"https://ca.example:443/acme/order/1",
		"https://CA.EXAMPLE/acme/orders?cursor=2",
	} {
		if err := validateACMEResourceURL(directory, candidate); err != nil {
			t.Errorf("valid ACME resource URL rejected: %q: %v", candidate, err)
		}
	}
}

func TestResolveACMEOrderLocationBeforeReturning(t *testing.T) {
	client := &ACMEClient{
		dirLoc:          "https://ca.example/acme/directory",
		strictResources: true,
	}
	base := "https://ca.example/acme/new-order"
	for _, test := range []struct {
		input string
		want  string
	}{
		{"../orders/1?token=%2F", "https://ca.example/orders/1?token=%2F"},
		{"https://ca.example/acme/a/../order/1?token=%2f", "https://ca.example/acme/a/../order/1?token=%2f"},
	} {
		got, err := client.resolveACMEResourceReference(base, test.input)
		if err != nil || got != test.want {
			t.Fatalf("Location %q: got %q, want %q, err %v", test.input, got, test.want, err)
		}
	}
	for _, input := range []string{
		"https://foreign.example/acme/order/1",
		"https://user@ca.example/acme/order/1",
		"https://ca.example/acme/order/1#",
		"//foreign.example/order/1",
		"https://ca.example/acme/order/1?x=%0a",
		"https://ca.example/acme/order/1?x=%ZZ",
		"https://ca.example:/acme/order/1",
		"https://%C3%A9.example/acme/order/1",
		"https://ca.example?cursor=1",
		"https://ca.example/acme/order/1?x=é",
		"https://ca.example/acme/order/1?x=\u202e",
		"https://ca.example/acme/" + strings.Repeat("x", maxGenericACMEURLBytes),
	} {
		if _, err := client.resolveACMEResourceReference(base, input); err == nil {
			t.Fatalf("unsafe order Location accepted: %q", input)
		}
	}
}

func TestStrictACMEResourceSyntaxBeforeSignedRequest(t *testing.T) {
	if validACMEResourceSyntax("https://%C3%A9.example/acme/order/1") {
		t.Fatal("percent-encoded Unicode host passed the syntax boundary")
	}
	for _, resource := range []string{
		"https://ca%2Fother.example/acme/order/1",
		"https://ca%20other.example/acme/order/1",
		"https://ca%2Eexample/acme/order/1",
	} {
		if validACMEResourceSyntax(resource) {
			t.Fatalf("percent-encoded authority passed syntax boundary: %q", resource)
		}
	}
	for _, resource := range []string{
		"https://xn--9ca.example/acme/order/1",
		"https://[2001:db8::1]/acme/order/1",
		"https://ca.example:443/acme/order/1?cursor=%2F",
	} {
		if !validACMEResourceSyntax(resource) {
			t.Fatalf("exact ASCII ACME resource was rejected: %q", resource)
		}
	}
	client := &ACMEClient{
		dirLoc:          "https://ca.example/acme/directory",
		strictResources: true,
	}
	if err := client.validateResourceURL("https://ca.example/acme/order/i%2Fd?cursor=2&x=%2F"); err != nil {
		t.Fatalf("valid encoded ACME resource refused: %v", err)
	}
	for _, resource := range []string{
		"https://ca%2Fother.example/acme/order/1",
		"https://ca.example/acme/order/1?x=%0a",
		"https://ca.example/acme/order/1?x=%ZZ",
		"https://ca.example:/acme/order/1",
		"https://%C3%A9.example/acme/order/1",
		"https://ca.example?cursor=1",
		"https://ca.example/acme/order/1?x=é",
		"https://ca.example/acme/order/1?x=\u202e",
		"https://ca.example/acme/order/1#",
		"https://user@ca.example/acme/order/1",
		"https://other.example/acme/order/1",
	} {
		if err := client.validateResourceURL(resource); err == nil {
			t.Fatalf("unsafe signed ACME resource accepted: %q", resource)
		}
	}
}

func TestACMEClientRejectsForeignURLBeforeNonceOrSignature(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	client := &ACMEClient{
		Key:    key,
		dirLoc: "https://ca.example/acme/directory",
		dir: &acmeAPI.Directory{
			NewNonce: "https://ca.example/acme/new-nonce",
		},
		client: &http.Client{Transport: clientTransportFunc(func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return nil, io.EOF
		})},
	}
	if _, err := client.post([]byte(`{}`), "https://foreign.example/acme/order", withJWK(client)); err == nil {
		t.Fatal("foreign signed resource URL was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("a nonce or signed request was sent to a foreign origin")
	}
	client.dir.NewNonce = "https://foreign.example/acme/new-nonce"
	if _, err := client.GetNonce(); err == nil {
		t.Fatal("foreign nonce URL was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("a nonce request was sent to a foreign origin")
	}
}
