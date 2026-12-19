// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegisterGenericACMEAccountRequiresConsentAndBinding(t *testing.T) {
	var posts atomic.Int32
	var server *httptest.Server
	var macKey [32]byte
	if _, err := rand.Read(macKey[:]); err != nil {
		t.Fatal(err)
	}
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   server.URL + "/nonce",
				"newAccount": server.URL + "/account",
				"meta": map[string]any{
					"termsOfService":          server.URL + "/terms",
					"externalAccountRequired": true,
				},
			})
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
		case "/account":
			posts.Add(1)
			if err := verifyGenericRegistrationJWS(r, server.URL, macKey[:]); err != nil {
				t.Errorf("registration JWS: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Location", server.URL+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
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
	valid := GenericACMERegistration{
		Contact:        []string{"mailto:admin@example.org"},
		AgreedTermsURL: server.URL + "/terms",
		EABKeyID:       "binding-key-1",
		EABMACKey:      macKey[:],
	}
	for _, invalid := range []GenericACMERegistration{
		{Contact: valid.Contact, EABKeyID: valid.EABKeyID, EABMACKey: valid.EABMACKey},
		{Contact: valid.Contact, AgreedTermsURL: valid.AgreedTermsURL},
		{Contact: valid.Contact, AgreedTermsURL: valid.AgreedTermsURL,
			EABKeyID: valid.EABKeyID, EABMACKey: macKey[:16]},
		{Contact: []string{"mailto:a@example.org?subject=unsafe"},
			AgreedTermsURL: valid.AgreedTermsURL, EABKeyID: valid.EABKeyID,
			EABMACKey: valid.EABMACKey},
	} {
		if _, err := client.RegisterGenericACMEAccount(invalid); err == nil {
			t.Fatal("invalid account registration was accepted")
		}
	}
	if posts.Load() != 0 {
		t.Fatal("invalid account registration reached the server")
	}
	account, err := client.RegisterGenericACMEAccount(valid)
	if err != nil {
		t.Fatal(err)
	}
	if account.Status != "valid" || client.AccountURL() != server.URL+"/account/1" || posts.Load() != 1 {
		t.Fatalf("selected account = %#v, URL = %s, posts = %d",
			account, client.AccountURL(), posts.Load())
	}
	if _, err := client.RegisterGenericACMEAccount(valid); err == nil || posts.Load() != 1 {
		t.Fatal("registration repeated after account selection")
	}
}

func TestRegisterGenericACMEAccountRejectsForeignEndpointBeforeNonce(t *testing.T) {
	var requests atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   server.URL + "/nonce",
			"newAccount": "https://foreign.example/new-account",
		})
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
	if _, err := client.RegisterGenericACMEAccount(GenericACMERegistration{}); err == nil {
		t.Fatal("foreign newAccount endpoint was accepted")
	}
	if requests.Load() != 1 {
		t.Fatalf("foreign endpoint caused %d requests, want directory GET only", requests.Load())
	}
}

func TestGenericACMEAccountRecoversAfterLostCreationResponse(t *testing.T) {
	var accountPosts atomic.Int32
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
			if accountPosts.Add(1) == 1 {
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Errorf("hijack lost response: %v", err)
					return
				}
				_ = connection.Close()
				return
			}
			var envelope struct {
				Payload string `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
				t.Errorf("decode recovery JWS: %v", err)
				return
			}
			payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
			if err != nil || string(payload) != `{"onlyReturnExisting":true}` {
				t.Errorf("recovery payload = %s, err = %v", payload, err)
				return
			}
			w.Header().Set("Location", server.URL+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "valid",
				"orders": server.URL + "/account/1/orders",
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
	if _, err := client.RegisterGenericACMEAccount(GenericACMERegistration{}); err == nil {
		t.Fatal("lost account response was reported as success")
	}
	if client.AccountURL() != "" {
		t.Fatal("uncertain account creation selected a local account")
	}
	if _, err := client.RegisterGenericACMEAccount(GenericACMERegistration{}); err == nil ||
		accountPosts.Load() != 1 {
		t.Fatal("uncertain account creation was sent a second time")
	}
	if _, err := client.RecoverExistingACMEAccount(); err != nil {
		t.Fatal(err)
	}
	if client.AccountURL() != server.URL+"/account/1" || accountPosts.Load() != 2 {
		t.Fatalf("account URL = %s, requests = %d", client.AccountURL(), accountPosts.Load())
	}
}

func TestGenericACMEAccountDoesNotRetryAfterMalformedCreationResponse(t *testing.T) {
	var accountPosts atomic.Int32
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
			accountPosts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", server.URL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"status":"valid","status":"deactivated","orders":"`+server.URL+`/orders"}`)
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
	if _, err := client.RegisterGenericACMEAccount(GenericACMERegistration{}); err == nil {
		t.Fatal("malformed creation response accepted")
	}
	if _, err := client.RegisterGenericACMEAccount(GenericACMERegistration{}); err == nil ||
		accountPosts.Load() != 1 {
		t.Fatal("malformed creation response caused a second newAccount request")
	}
}

func TestGenericACMEAccountConcurrentRegistrationSendsOnce(t *testing.T) {
	var accountPosts atomic.Int32
	var server *httptest.Server
	entered := make(chan struct{})
	release := make(chan struct{})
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
			accountPosts.Add(1)
			close(entered)
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", server.URL+"/account/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "valid",
				"orders": server.URL + "/account/1/orders",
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
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, registerErr := client.RegisterGenericACMEAccount(GenericACMERegistration{})
			results <- registerErr
		}()
	}
	close(start)
	<-entered
	close(release)
	var successes int
	for i := 0; i < 2; i++ {
		if result := <-results; result == nil {
			successes++
		}
	}
	if successes != 1 || accountPosts.Load() != 1 {
		t.Fatalf("registrations succeeded = %d, newAccount requests = %d", successes, accountPosts.Load())
	}
}

func verifyGenericRegistrationJWS(request *http.Request, origin string, key []byte) error {
	var outer struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.NewDecoder(request.Body).Decode(&outer); err != nil {
		return err
	}
	outerProtected, err := base64.RawURLEncoding.DecodeString(outer.Protected)
	if err != nil {
		return err
	}
	var outerHeader struct {
		JWK map[string]any `json:"jwk"`
	}
	if err := json.Unmarshal(outerProtected, &outerHeader); err != nil {
		return err
	}
	accountPayload, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		return err
	}
	var account struct {
		Contact []string `json:"contact"`
		Terms   bool     `json:"termsOfServiceAgreed"`
		Binding struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		} `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(accountPayload, &account); err != nil {
		return err
	}
	if !account.Terms || len(account.Contact) != 1 ||
		account.Contact[0] != "mailto:admin@example.org" {
		return errors.New("incorrect contact or terms")
	}
	protected, err := base64.RawURLEncoding.DecodeString(account.Binding.Protected)
	if err != nil {
		return err
	}
	var headers map[string]any
	if err := json.Unmarshal(protected, &headers); err != nil {
		return err
	}
	if headers["alg"] != "HS256" || headers["kid"] != "binding-key-1" ||
		headers["url"] != origin+"/account" || headers["nonce"] != nil {
		return errors.New("incorrect external binding header")
	}
	bindingPayload, err := base64.RawURLEncoding.DecodeString(account.Binding.Payload)
	if err != nil {
		return err
	}
	var bindingKey map[string]any
	if err := json.Unmarshal(bindingPayload, &bindingKey); err != nil {
		return err
	}
	if !reflect.DeepEqual(bindingKey, outerHeader.JWK) {
		return errors.New("external binding key differs from account JWK")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(account.Binding.Protected + "." + account.Binding.Payload))
	signature, err := base64.RawURLEncoding.DecodeString(account.Binding.Signature)
	if err != nil {
		return err
	}
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return errors.New("external binding MAC mismatch")
	}
	return nil
}
