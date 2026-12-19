// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRecoverExistingACMEAccountUsesOnlyReturnExisting(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   server.URL + "/nonce",
				"newAccount": server.URL + "/account",
			})
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account":
			var envelope struct {
				Payload string `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
				t.Errorf("decode JWS envelope: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
			if err != nil {
				t.Errorf("decode JWS payload: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var request map[string]json.RawMessage
			if err := json.Unmarshal(payload, &request); err != nil ||
				len(request) != 1 || string(request["onlyReturnExisting"]) != "true" {
				t.Errorf("account recovery payload = %s, err = %v", payload, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Location", server.URL+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "valid",
				"orders": server.URL + "/account/1/orders",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := NewGenericACMEClient(GenericACMEClientConfig{
		DirectoryURL: server.URL + "/directory",
		AccountKey:   key,
		RootCAs:      roots,
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	account, err := client.RecoverExistingACMEAccount()
	if err != nil {
		t.Fatal(err)
	}
	if account.Status != "valid" || client.AccountURL() != server.URL+"/account/1" {
		t.Fatalf("recovered account = %#v, URL = %s", account, client.AccountURL())
	}
	if _, err := client.RecoverExistingACMEAccount(); err == nil {
		t.Fatal("second recovery changed an already selected account")
	}
}

func TestRecoverExistingACMEAccountRejectsForeignLocation(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce": server.URL + "/nonce", "newAccount": server.URL + "/account",
			})
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account":
			w.Header().Set("Location", "https://foreign.example/account/1")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "valid", "orders": server.URL + "/orders",
			})
		}
	}))
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := NewGenericACMEClient(GenericACMEClientConfig{
		DirectoryURL: server.URL + "/directory",
		AccountKey:   key,
		RootCAs:      roots,
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RecoverExistingACMEAccount(); err == nil {
		t.Fatal("foreign account Location accepted")
	}
	if client.AccountURL() != "" || client.acc != nil {
		t.Fatal("rejected account was selected locally")
	}
}
