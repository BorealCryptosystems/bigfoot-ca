// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStrictTLSServerRejectsHTTPFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := New(listener.Addr().String(), http.NotFoundHandler(), nil)
	server.RequireTLS = true
	if err := server.Serve(listener); err == nil || !strings.Contains(err.Error(), "invalid TLS configuration") {
		t.Fatalf("strict server accepted HTTP fallback: %v", err)
	}
}

func TestStrictTLSServerRejectsWeakReload(t *testing.T) {
	server := New("127.0.0.1:0", http.NotFoundHandler(), nil)
	server.RequireTLS = true
	weak := New(server.Addr, http.NotFoundHandler(), nil)
	if err := server.Reload(weak); err == nil || !strings.Contains(err.Error(), "cannot be weakened") {
		t.Fatalf("strict server accepted weak reload: %v", err)
	}
	if !server.RequireTLS {
		t.Fatal("reload changed the strict flag")
	}

	identity := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	weak.RequireTLS = true
	weak.TLSConfig = &tls.Config{
		GetCertificate: identity,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      x509.NewCertPool(),
	}
	if err := server.Reload(weak); err == nil || !strings.Contains(err.Error(), "invalid TLS configuration") {
		t.Fatalf("strict server accepted empty client roots: %v", err)
	}
}

func TestPQTLSServerRejectsProfileDowngrade(t *testing.T) {
	server := New("127.0.0.1:0", http.NotFoundHandler(), nil)
	server.RequireTLS = true
	server.RequirePQProfile = true
	weaker := New(server.Addr, http.NotFoundHandler(), nil)
	weaker.RequireTLS = true
	if err := server.Reload(weaker); err == nil || !strings.Contains(err.Error(), "cannot be weakened") {
		t.Fatalf("PQ server accepted profile downgrade: %v", err)
	}
	if !server.RequirePQProfile {
		t.Fatal("reload changed the PQ flag")
	}
}

func TestServerReturnsUnexpectedListenerFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := New(listener.Addr().String(), http.NotFoundHandler(), nil)
	result := make(chan error, 1)
	go func() {
		result <- server.Serve(listener)
	}()
	response, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "unexpected server error") {
			t.Fatalf("listener failure was not reported: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener failure left the server waiting for a reload")
	}
	reloadResult := make(chan error, 1)
	go func() {
		reloadResult <- server.Reload(New(server.Addr, http.NotFoundHandler(), nil))
	}()
	select {
	case err := <-reloadResult:
		if err == nil || !strings.Contains(err.Error(), "server is no longer serving") {
			t.Fatalf("reload of a stopped server was not refused: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reload blocked after unexpected listener failure")
	}
}
