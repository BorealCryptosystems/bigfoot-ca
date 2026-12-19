// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestGetAccountOrdersFollowsSignedRFCObjectPages(t *testing.T) {
	var orderRequests atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/orders":
			orderRequests.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read signed request: %v", err)
				return
			}
			jws, err := jose.ParseJWS(string(body))
			if err != nil {
				t.Errorf("parse signed request: %v", err)
				return
			}
			protectedURL, _ := jws.Signatures[0].Protected.ExtraHeaders["url"].(string)
			if protectedURL != server.URL+r.URL.RequestURI() {
				t.Errorf("signed URL = %q, request URL = %q", protectedURL, server.URL+r.URL.RequestURI())
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.RawQuery {
			case "":
				w.Header().Set("Link", `<`+server.URL+`/orders?cursor=YQ>; rel="next"`)
				_ = json.NewEncoder(w).Encode(map[string][]string{
					"orders": {server.URL + "/order/1"},
				})
			case "cursor=YQ":
				_ = json.NewEncoder(w).Encode(map[string][]string{
					"orders": {server.URL + "/order/2"},
				})
			default:
				t.Errorf("unexpected orders query %q", r.URL.RawQuery)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	key, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	client := &ACMEClient{
		client: &http.Client{Transport: server.Client().Transport, Timeout: time.Second},
		dirLoc: server.URL + "/directory",
		dir: &acmeAPI.Directory{
			NewNonce: server.URL + "/nonce",
		},
		Key: key,
		kid: server.URL + "/account/1",
		acc: &acme.Account{OrdersURL: server.URL + "/orders"},
	}
	orders, err := client.GetAccountOrders()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{server.URL + "/order/1", server.URL + "/order/2"}
	if !reflect.DeepEqual(orders, want) || orderRequests.Load() != 2 {
		t.Fatalf("orders = %v, requests = %d", orders, orderRequests.Load())
	}
}

func TestNextAccountOrdersURLRejectsMalformedOrAmbiguousLinks(t *testing.T) {
	base := "https://ca.example/account/1/orders"
	for _, value := range []string{
		`<https://user@ca.example/account/1/orders>; rel="next"`,
		`<https://ca.example/account/1/orders#fragment>; rel="next"`,
		`<https://ca.example/account/1/orders>; rel="next"; anchor="https://ca.example/other"`,
		`<https://ca.example/account/1/orders?cursor=YQ>; rel="next", <https://ca.example/other>; rel="next"`,
	} {
		if next, err := nextAccountOrdersURL(http.Header{"Link": {value}}, base); err == nil {
			t.Fatalf("unsafe Link %q accepted as %q", value, next)
		}
	}
	foreign := `https://other.example/account/1/orders?cursor=YQ`
	next, err := nextAccountOrdersURL(http.Header{"Link": {`<` + foreign + `>; rel="next"`}}, base)
	if err != nil || next != foreign {
		t.Fatalf("absolute next link was not parsed: %q, %v", next, err)
	}
	client := &ACMEClient{dirLoc: "https://ca.example/directory", strictResources: true}
	if client.validateResourceURL(next) == nil {
		t.Fatal("foreign next link was approved for signing")
	}
}

func TestGetAccountOrdersRefusesDeactivatedGenericAccountBeforeNetwork(t *testing.T) {
	var requests atomic.Int32
	client := &ACMEClient{
		client: &http.Client{Transport: clientTransportFunc(func(*http.Request) (*http.Response, error) {
			requests.Add(1)
			return nil, io.EOF
		})},
		dirLoc: "https://ca.example/directory",
		acc: &acme.Account{
			Status:    acme.StatusDeactivated,
			OrdersURL: "https://ca.example/account/1/orders",
		},
		strictResources: true,
	}
	if _, err := client.GetAccountOrders(); err == nil || requests.Load() != 0 {
		t.Fatalf("deactivated account orders request = %d, err = %v", requests.Load(), err)
	}
}
