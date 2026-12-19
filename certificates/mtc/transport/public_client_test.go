// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPublicClientPinsPrefixAndRequiresServerTrust(t *testing.T) {
	opts := ClientOptions{
		Timeout: time.Second, MaxRequestBytes: 1,
		MaxResponseBytes: 1024,
	}
	verified := &tls.Config{RootCAs: x509.NewCertPool()}
	client, err := NewPublicClient("https://ca.example.test/c2sp",
		verified, opts)
	if err != nil || client.base != "https://ca.example.test/c2sp" {
		t.Fatalf("public prefix: %v, %v", client, err)
	}
	rootClient, err := NewPublicClient("https://ca.example.test", verified, opts)
	if err != nil || rootClient.base != "https://ca.example.test" {
		t.Fatalf("root public prefix: %v, %v", rootClient, err)
	}
	for _, prefix := range []string{
		"http://ca.example.test/c2sp",
		"https://ca.example.test/",
		"https://ca.example.test/c2sp/",
		"https://ca.example.test/c2sp/../private",
		"https://ca.example.test/c2sp?redirect=other",
		"https://other@ca.example.test/c2sp",
		"https://CA.example.test/c2sp",
		"https://ca.example.test.:443/c2sp",
		"https://ca.example.test:443/c2sp",
		"https://ca.example.test:/c2sp",
		"https://ca.example.test:0443/c2sp",
	} {
		if _, err := NewPublicClient(prefix, verified, opts); err == nil {
			t.Errorf("accepted invalid public prefix %q", prefix)
		}
	}
	if _, err := NewPublicClient("https://ca.example.test/c2sp",
		&tls.Config{}, opts); err == nil {
		t.Error("accepted implicit server trust")
	}
	if _, err := NewPublicClient("https://ca.example.test/c2sp",
		&tls.Config{RootCAs: x509.NewCertPool(),
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &tls.Certificate{}, nil
			}}, opts); err == nil {
		t.Error("accepted client identity for public distribution")
	}
}

func TestPublicClientRootPrefixReadsCheckpoint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Path != "/1/checkpoint" {
			t.Errorf("unexpected resource path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if _, err := w.Write([]byte("checkpoint")); err != nil {
			t.Errorf("write checkpoint: %v", err)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	rpc, err := NewPublicClient(server.URL,
		&tls.Config{RootCAs: roots}, ClientOptions{
			Timeout: time.Second, MaxRequestBytes: 1, MaxResponseBytes: 1024,
		})
	if err != nil {
		t.Fatal(err)
	}
	got, err := (DistributionClient{RPC: rpc}).read(context.Background(),
		"/1/checkpoint", 1024, "text/plain; charset=utf-8")
	if err != nil || !bytes.Equal(got, []byte("checkpoint")) {
		t.Fatalf("root prefix checkpoint read: %q, %v", got, err)
	}
}
