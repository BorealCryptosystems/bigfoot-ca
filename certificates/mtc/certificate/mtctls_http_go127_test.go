// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func TestMTCTLSTrustAnchorHTTP11(t *testing.T) {
	der, trust, _, _, key := testSignedStandaloneAt(t, time.Now())
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	defer server.Close()
	serverConfig := &mtctls.Config{
		MinVersion: mtctls.VersionTLS13,
		MaxVersion: mtctls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		Certificates: []mtctls.Certificate{{
			Certificate:   [][]byte{der},
			PrivateKey:    key,
			Leaf:          leaf,
			TrustAnchorID: trust.CAID,
		}},
	}
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Serve(mtctls.NewListener(listener, serverConfig))
	}()
	clientConfig := &mtctls.Config{
		MinVersion:              mtctls.VersionTLS13,
		MaxVersion:              mtctls.VersionTLS13,
		ServerName:              "example.test",
		InsecureSkipVerify:      true,
		NextProtos:              []string{"http/1.1"},
		RequestedTrustAnchorIDs: [][]byte{trust.CAID},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) != 1 ||
				len(state.RequestedTrustAnchorIDs) != 1 ||
				!bytes.Equal(state.RequestedTrustAnchorIDs[0], trust.CAID) {
				return ErrCertificate
			}
			_, verifyErr := VerifyStandalone(state.PeerCertificates[0].Raw, trust)
			return verifyErr
		},
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: false,
		DialTLSContext: (&mtctls.Dialer{
			Config: clientConfig,
		}).DialContext,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://"+listener.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("HTTP/1.1 over MTC trust-anchor TLS failed: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.ProtoMajor != 1 {
		t.Fatalf("unexpected HTTP response: %s, %s", response.Status, response.Proto)
	}
	server.Close()
	if serveErr := <-serverResult; serveErr != nil && serveErr != http.ErrServerClosed {
		t.Fatalf("HTTP server stopped unexpectedly: %v", serveErr)
	}
}
