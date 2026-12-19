// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestGenericACMEAccountUpdateAndDeactivation(t *testing.T) {
	key, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var accountRequests atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account/1":
			requestNumber := accountRequests.Add(1)
			encoded, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				t.Errorf("read account JWS: %v", readErr)
				return
			}
			jws, parseErr := jose.ParseJWS(string(encoded))
			if parseErr != nil {
				t.Errorf("parse account JWS: %v", parseErr)
				return
			}
			payload, verifyErr := jws.Verify(key.Public())
			if verifyErr != nil {
				t.Errorf("verify account JWS: %v", verifyErr)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", server.URL+"/account/1")
			switch requestNumber {
			case 1:
				if string(payload) != `{"contact":[]}` {
					t.Errorf("contact update payload = %s", payload)
				}
				_, _ = io.WriteString(w, `{"status":"valid","orders":"`+server.URL+`/orders"}`)
			case 2:
				if string(payload) != `{"status":"deactivated"}` {
					t.Errorf("deactivation payload = %s", payload)
				}
				_, _ = io.WriteString(w, `{"status":"deactivated","orders":"`+server.URL+`/orders"}`)
			default:
				t.Errorf("unexpected account request %d", requestNumber)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := &ACMEClient{
		client:          &http.Client{Transport: server.Client().Transport, Timeout: time.Second},
		dirLoc:          server.URL + "/directory",
		dir:             &acmeAPI.Directory{NewNonce: server.URL + "/nonce"},
		Key:             key,
		kid:             server.URL + "/account/1",
		acc:             &acme.Account{Status: acme.StatusValid, OrdersURL: server.URL + "/orders"},
		strictResources: true,
	}
	if _, err := client.UpdateGenericACMEAccount(nil); err == nil {
		t.Fatal("implicit nil contacts were accepted")
	}
	updated, err := client.UpdateGenericACMEAccount([]string{})
	if err != nil || updated.Status != acme.StatusValid || len(updated.Contact) != 0 {
		t.Fatalf("cleared contacts = %#v, err = %v", updated, err)
	}
	updated.Status = acme.StatusDeactivated
	updated.OrdersURL = "https://other.example/orders"
	if client.acc.Status != acme.StatusValid ||
		client.acc.OrdersURL != server.URL+"/orders" {
		t.Fatal("updated return value mutated selected account")
	}
	deactivated, err := client.DeactivateGenericACMEAccount()
	if err != nil || deactivated.Status != acme.StatusDeactivated ||
		client.acc.Status != acme.StatusDeactivated {
		t.Fatalf("deactivation = %#v, err = %v", deactivated, err)
	}
	deactivated.Status = acme.StatusValid
	deactivated.OrdersURL = "https://other.example/orders"
	if client.acc.Status != acme.StatusDeactivated ||
		client.acc.OrdersURL != server.URL+"/orders" {
		t.Fatal("returned account mutated selected state")
	}
	if _, err := client.GetAccountOrders(); err == nil {
		t.Fatal("mutated return value enabled orders of a deactivated account")
	}
	if _, err := client.UpdateGenericACMEAccount([]string{}); err == nil ||
		accountRequests.Load() != 2 {
		t.Fatal("deactivated account accepted a new mutation")
	}
}

func TestGenericACMEAccountRejectsAmbiguousResponseWithoutStateChange(t *testing.T) {
	for _, sample := range []struct {
		name     string
		location string
		body     string
	}{
		{"status alias", "https://ca.example/account/1", `{"status":"deactivated","Status":"valid","orders":"https://ca.example/orders"}`},
		{"foreign account", "https://ca.example/account/2", `{"status":"valid","orders":"https://ca.example/orders"}`},
		{"missing orders", "https://ca.example/account/1", `{"status":"valid"}`},
	} {
		t.Run(sample.name, func(t *testing.T) {
			before := &acme.Account{Status: acme.StatusValid, OrdersURL: "https://ca.example/orders"}
			client := &ACMEClient{
				dirLoc:          "https://ca.example/directory",
				kid:             "https://ca.example/account/1",
				acc:             before,
				strictResources: true,
			}
			response := &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type": {"application/json"},
					"Location":     {sample.location},
				},
				Body: io.NopCloser(strings.NewReader(sample.body)),
			}
			if _, err := client.readGenericAccountResponse(response, acme.StatusValid); err == nil {
				t.Fatal("untrusted account response accepted")
			}
			if client.acc != before {
				t.Fatal("rejected response changed selected account")
			}
		})
	}
}

func TestGenericACMEAccountUpdateReturnsUserActionRequired(t *testing.T) {
	key, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account/1":
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Link", `<https://terms.example/new>;rel="terms-of-service"`)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"type":"`+acmeUserActionRequiredType+
				`","detail":"do not print me","instance":"https://ca.example/agree"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	before := &acme.Account{Status: acme.StatusValid, OrdersURL: server.URL + "/orders"}
	client := &ACMEClient{
		client:          &http.Client{Transport: server.Client().Transport, Timeout: time.Second},
		dirLoc:          server.URL + "/directory",
		dir:             &acmeAPI.Directory{NewNonce: server.URL + "/nonce"},
		Key:             key,
		kid:             server.URL + "/account/1",
		acc:             before,
		strictResources: true,
	}
	_, err = client.UpdateGenericACMEAccount([]string{})
	var problem *GenericACMEProblemError
	if !errors.As(err, &problem) || problem.Type != acmeUserActionRequiredType ||
		problem.TermsURL != "https://terms.example/new" ||
		problem.InstanceURL != "https://ca.example/agree" || client.acc != before {
		t.Fatalf("userActionRequired result = %#v, err = %v", problem, err)
	}
}

func TestSelectGenericACMEAccountReturnsIndependentNestedData(t *testing.T) {
	client := &ACMEClient{
		dirLoc:          "https://ca.example/directory",
		strictResources: true,
	}
	response := &http.Response{
		StatusCode: http.StatusCreated,
		Header: http.Header{
			"Content-Type": {"application/json"},
			"Location":     {"https://ca.example/account/1"},
		},
		Body: io.NopCloser(strings.NewReader(`{"status":"valid",` +
			`"orders":"https://ca.example/account/1/orders",` +
			`"contact":["mailto:admin@example.org"],` +
			`"externalAccountBinding":{"nested":{"value":"safe"}}}`)),
	}
	returned, err := client.selectGenericACMEAccount(response)
	if err != nil {
		t.Fatal(err)
	}
	returned.Status = acme.StatusDeactivated
	returned.OrdersURL = "https://other.example/orders"
	returned.Contact[0] = "mailto:attacker@example.org"
	returned.ExternalAccountBinding.(map[string]any)["nested"].(map[string]any)["value"] = "changed"
	if client.acc.Status != acme.StatusValid ||
		client.acc.OrdersURL != "https://ca.example/account/1/orders" ||
		client.acc.Contact[0] != "mailto:admin@example.org" ||
		client.acc.ExternalAccountBinding.(map[string]any)["nested"].(map[string]any)["value"] != "safe" {
		t.Fatal("returned account shares mutable state with selected account")
	}
}
