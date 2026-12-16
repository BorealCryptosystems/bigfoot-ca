// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"context"
	standardtls "crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"golang.org/x/net/http2"
)

func TestMTCTLSTrustAnchorHTTP2(t *testing.T) {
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
	serverResult := make(chan error, 1)
	go func() {
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverResult <- acceptErr
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		connection := mtctls.Server(raw, &mtctls.Config{
			MinVersion: mtctls.VersionTLS13,
			MaxVersion: mtctls.VersionTLS13,
			NextProtos: []string{"h2"},
			Certificates: []mtctls.Certificate{{
				Certificate:   [][]byte{der},
				PrivateKey:    key,
				Leaf:          leaf,
				TrustAnchorID: trust.CAID,
			}},
		})
		if handshakeErr := connection.Handshake(); handshakeErr != nil {
			serverResult <- handshakeErr
			return
		}
		if connection.ConnectionState().NegotiatedProtocol != "h2" {
			serverResult <- ErrCertificate
			return
		}
		(&http2.Server{}).ServeConn(connection, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}),
		})
		serverResult <- nil
	}()
	clientConfig := &mtctls.Config{
		MinVersion:              mtctls.VersionTLS13,
		MaxVersion:              mtctls.VersionTLS13,
		NextProtos:              []string{"h2"},
		ServerName:              "example.test",
		InsecureSkipVerify:      true,
		RequestedTrustAnchorIDs: [][]byte{trust.CAID},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			if state.NegotiatedProtocol != "h2" || !state.PeerTrustAnchorMatched ||
				len(state.PeerCertificates) != 1 ||
				len(state.RequestedTrustAnchorIDs) != 1 ||
				!bytes.Equal(state.RequestedTrustAnchorIDs[0], trust.CAID) {
				return ErrCertificate
			}
			_, verifyErr := VerifyStandalone(state.PeerCertificates[0].Raw, trust)
			return verifyErr
		},
	}
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string,
			_ *standardtls.Config,
		) (net.Conn, error) {
			return (&mtctls.Dialer{Config: clientConfig}).DialContext(ctx, network, addr)
		},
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
		t.Fatalf("HTTP/2 over MTC trust-anchor TLS failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.ProtoMajor != 2 {
		t.Fatalf("unexpected HTTP/2 response: %s, %s", response.Status, response.Proto)
	}
	transport.CloseIdleConnections()
	if serveErr := <-serverResult; serveErr != nil {
		t.Fatalf("HTTP/2 server stopped unexpectedly: %v", serveErr)
	}
}
