// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewGenericACMEClientRequiresExplicitClientIdentityForMTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			t.Error("directory request has no TLS client certificate")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce": serverURLForRequest(r) + "/nonce",
		})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	config := GenericACMEClientConfig{
		DirectoryURL: server.URL + "/directory",
		AccountKey:   key,
		RootCAs:      roots,
		Timeout:      time.Second,
	}
	if _, err := NewGenericACMEClient(config); err == nil {
		t.Fatal("mTLS directory accepted a client without an explicit certificate")
	}
	if len(server.TLS.Certificates) != 1 {
		t.Fatal("TLS test server has no certificate")
	}
	identity := server.TLS.Certificates[0]
	mismatch := identity
	mismatch.PrivateKey = key.Key
	config.ClientCertificate = &mismatch
	if _, err := NewGenericACMEClient(config); err == nil {
		t.Fatal("mismatched TLS client key was accepted")
	}
	config.ClientCertificate = &identity
	if _, err := NewGenericACMEClient(config); err != nil {
		t.Fatalf("explicit TLS client identity was rejected: %v", err)
	}
}

func TestNewGenericACMEClientAdditionalOriginIsExplicit(t *testing.T) {
	var resourceRequests atomic.Int32
	resource := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resourceRequests.Add(1)
		if r.Method == http.MethodGet && r.URL.Path == "/nonce" {
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/order" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer resource.Close()
	directory := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce": resource.URL + "/nonce",
		})
	}))
	defer directory.Close()
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(directory.Certificate())
	roots.AddCert(resource.Certificate())
	config := GenericACMEClientConfig{
		DirectoryURL: directory.URL + "/directory",
		AccountKey:   key,
		RootCAs:      roots,
		Timeout:      time.Second,
	}
	client, err := NewGenericACMEClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.post([]byte(`{}`), resource.URL+"/order", withJWK(client)); err == nil {
		t.Fatal("foreign resource accepted without an explicit origin")
	}
	if resourceRequests.Load() != 0 {
		t.Fatal("unapproved origin received a nonce or signed request")
	}
	config.AllowedOrigins = []string{resource.URL}
	client, err = NewGenericACMEClient(config)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.post([]byte(`{}`), resource.URL+"/order", withJWK(client))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if resourceRequests.Load() != 2 {
		t.Fatalf("approved origin request count = %d, want nonce and POST", resourceRequests.Load())
	}
}

func TestNewGenericACMEClientRejectsUnsafeConfiguration(t *testing.T) {
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []GenericACMEClientConfig{
		{DirectoryURL: "http://ca.example/directory", AccountKey: key, Timeout: time.Second},
		{DirectoryURL: "https://ca.example/directory", AccountKey: key},
		{DirectoryURL: "https://ca.example/directory", AccountKey: key, Timeout: time.Second,
			AllowedOrigins: []string{"http://foreign.example"}},
		{DirectoryURL: "https://ca.example/directory", AccountKey: key, Timeout: time.Second,
			AllowedOrigins: []string{"https://foreign.example/path"}},
		{DirectoryURL: "https://ca.example/directory", AccountKey: key, Timeout: time.Second,
			ClientCertificate: &tls.Certificate{}},
	} {
		if _, err := NewGenericACMEClient(config); err == nil {
			t.Fatalf("unsafe generic ACME configuration accepted: %+v", config)
		}
	}
}

func TestValidateACMEAllowedOriginsRejectsAmbiguousHosts(t *testing.T) {
	for _, origin := range []string{
		"https://%C3%A9.example.test",
		"https://é.example.test",
		"https://ca.example.test:",
		"https://ca.example.test:0",
		"https://ca.example.test:65536",
		"https://:8443",
		"https://ca.example.test/%2Fresource",
		"https://ca.example.test?",
		"https://ca.example.test/#fragment",
		"https://ca.example.test\n",
	} {
		t.Run(origin, func(t *testing.T) {
			if _, err := validateACMEAllowedOrigins([]string{origin}); err == nil {
				t.Fatalf("unsafe ACME origin accepted: %q", origin)
			}
		})
	}
	for _, origin := range []string{
		"https://ca.example.test",
		"https://xn--9ca.example.test:8443/",
		"https://[2001:db8::1]:8443",
	} {
		if got, err := validateACMEAllowedOrigins([]string{origin}); err != nil ||
			len(got) != 1 || got[0] != origin {
			t.Fatalf("safe ACME origin rejected or rewritten: %q, %v, %v", origin, got, err)
		}
	}
}

func TestGenericACMEDirectorySyntaxBeforeNetwork(t *testing.T) {
	const rewritten = "https://ca.example.test/a|b"
	parsed, err := url.Parse(rewritten)
	if err != nil || parsed.String() == rewritten ||
		parsed.Hostname() == "" || parsed.Path == "" {
		t.Fatalf("URL rewrite fixture is not discriminant: %v, %#v", err, parsed)
	}
	for _, directory := range []string{
		"https://%C3%A9.example.test/directory",
		"https://ca%2Fother.example.test/directory",
		"https://ca%20other.example.test/directory",
		"https://ca%2Eexample.test/directory",
		"https://é.example.test/directory",
		"https://ca.example.test:/directory",
		"https://ca.example.test:0/directory",
		"https://ca.example.test:65536/directory",
		"https://:443/directory",
		"https://ca.example.test/%0A",
		rewritten,
		"https://ca.example.test/directory?token=%0A",
		"https://user:password@ca.example.test/directory",
		"https://ca.example.test/directory#fragment",
		"https://ca.example.test\\other/directory",
	} {
		if validACMEDirectorySyntax(directory) {
			t.Fatalf("ambiguous ACME directory URL was accepted: %q", directory)
		}
	}
	for _, directory := range []string{
		"https://ca.example.test",
		"https://ca.example.test/",
		"https://xn--9ca.example.test:8443/acme/directory?tenant=%2F",
		"https://[2001:db8::1]/directory",
	} {
		if !validACMEDirectorySyntax(directory) {
			t.Fatalf("valid ACME directory URL was refused: %q", directory)
		}
	}
	key, err := newACMEAccountKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewGenericACMEClient(GenericACMEClientConfig{
		DirectoryURL: "https://%C3%A9.example.test/directory",
		AccountKey:   key,
		Timeout:      time.Second,
	}); err == nil || err.Error() != "generic ACME directory must be an HTTPS URL" {
		t.Fatalf("constructor did not reject before discovery: %v", err)
	}
}

func TestGenericACMEClientRejectsAmbientProxyAndMalformedNonce(t *testing.T) {
	var nonceStatus atomic.Int32
	var nonceValue atomic.Value
	var nonceRequests atomic.Int32
	nonceStatus.Store(http.StatusNoContent)
	nonceValue.Store("bm9uY2U")
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": server.URL + "/nonce"})
		case "/nonce":
			nonceRequests.Add(1)
			w.Header().Set("Replay-Nonce", nonceValue.Load().(string))
			w.WriteHeader(int(nonceStatus.Load()))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("HTTPS_PROXY", "https://unapproved-proxy.example")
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
	transport, ok := client.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatal("generic ACME transport follows an ambient HTTPS proxy")
	}
	tooLong := server.URL + "/" + strings.Repeat("a", maxGenericACMEURLBytes)
	if _, err := client.post([]byte(`{}`), tooLong, withJWK(client)); err == nil {
		t.Fatal("oversized ACME resource URL accepted")
	}
	if nonceRequests.Load() != 0 {
		t.Fatal("oversized URL fetched a nonce")
	}
	for _, candidate := range []struct {
		name   string
		status int
		nonce  string
	}{
		{"missing", http.StatusNoContent, ""},
		{"oversized", http.StatusNoContent, strings.Repeat("A", maxGenericACMENonceBytes+1)},
		{"invalid", http.StatusNoContent, "nonce"},
		{"redirect", http.StatusFound, "bm9uY2U"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			nonceStatus.Store(int32(candidate.status))
			nonceValue.Store(candidate.nonce)
			if _, err := client.GetNonce(); err == nil {
				t.Fatal("malformed ACME nonce response accepted")
			}
		})
	}
}

func serverURLForRequest(r *http.Request) string {
	return "https://" + r.Host
}
