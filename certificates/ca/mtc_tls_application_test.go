// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/demohttps"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

// testMTCApplicationTLS exercises an ACME-issued MTC leaf on an application
// TLS endpoint. The CA and ACME service endpoints retain classical TLS.
func testMTCApplicationTLS(t *testing.T, der []byte,
	key ed25519.PrivateKey, trust certificate.Trust,
) {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	trust.Now = time.Now().UTC()
	trust.Purpose = x509.ExtKeyUsageServerAuth
	trust.DNSName = "127.0.0.1"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	page := []byte("<!doctype html><title>MTC demo</title>")
	server, err := demohttps.NewStandalone("127.0.0.1", mtctls.Certificate{
		Certificate:   [][]byte{der},
		PrivateKey:    key,
		Leaf:          leaf,
		TrustAnchorID: trust.CAID,
	}, trust, page, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			t.Errorf("MTC demo shutdown: %v", err)
		}
	})
	serveResult := make(chan error, 1)
	go func() {
		serveResult <- server.Serve(listener)
	}()
	clientConfig := &mtctls.Config{
		MinVersion:              mtctls.VersionTLS13,
		MaxVersion:              mtctls.VersionTLS13,
		ServerName:              "127.0.0.1",
		NextProtos:              []string{"http/1.1"},
		InsecureSkipVerify:      true,
		RequestedTrustAnchorIDs: [][]byte{trust.CAID},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			return certificate.VerifyTLSStandalonePeer(state, trust)
		},
	}
	transport := &http.Transport{
		DialTLSContext: (&mtctls.Dialer{Config: clientConfig}).DialContext,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+listener.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("ACME-issued MTC application TLS failed: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK ||
		string(body) != string(page) {
		t.Fatalf("application returned %s", response.Status)
	}
	badConfig := clientConfig.Clone()
	badID := append([]byte(nil), trust.CAID...)
	badID[len(badID)-1] ^= 1
	badConfig.RequestedTrustAnchorIDs = [][]byte{badID}
	badTransport := &http.Transport{
		DialTLSContext: (&mtctls.Dialer{Config: badConfig}).DialContext,
	}
	defer badTransport.CloseIdleConnections()
	if _, err := (&http.Client{Transport: badTransport}).Do(request.Clone(ctx)); err == nil {
		t.Fatal("server accepted a client requesting the wrong MTC anchor")
	}
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serveResult; err != nil && err != http.ErrServerClosed {
		t.Fatalf("application TLS server stopped unexpectedly: %v", err)
	}
}
