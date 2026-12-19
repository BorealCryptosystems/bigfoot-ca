// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestTLS13LocalCertificateMessageBytes(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	message := &certificateMsgTLS13{
		certificate:        certificates[1],
		trustAnchorMatched: true,
	}
	expected, err := message.marshal()
	if err != nil {
		t.Fatal(err)
	}
	wantBytes := 4 + 1 + 3 +
		3 + len(certificates[1].Certificate[0]) + 2 + 4 +
		3 + len(certificates[1].Certificate[1]) + 2
	if len(expected) != wantBytes {
		t.Fatalf("TLS Certificate encoding has %d bytes, want %d", len(expected), wantBytes)
	}

	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	if err := serverRaw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := clientRaw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	server := Server(serverRaw, &Config{
		Certificates: certificates,
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	})
	client := Client(clientRaw, &Config{
		RootCAs:                 roots,
		ServerName:              "localhost",
		MinVersion:              VersionTLS13,
		MaxVersion:              VersionTLS13,
		RequestedTrustAnchorIDs: [][]byte{{0x2b}},
	})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	clientErr := client.Handshake()
	clientState := client.ConnectionState()
	clientRaw.Close()
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	serverState := server.ConnectionState()
	if !serverState.HandshakeComplete || serverState.DidResume ||
		serverState.Version != VersionTLS13 ||
		serverState.LocalCertificateMessageBytes != len(expected) ||
		len(serverState.LocalCertificate) != len(certificates[1].Certificate) ||
		!bytes.Equal(serverState.LocalCertificate[0], certificates[1].Certificate[0]) {
		t.Fatalf("incorrect server Certificate measurement: complete=%t resumed=%t version=%x bytes=%d want=%d",
			serverState.HandshakeComplete, serverState.DidResume, serverState.Version,
			serverState.LocalCertificateMessageBytes, len(expected))
	}
	if !clientState.HandshakeComplete || clientState.LocalCertificateMessageBytes != 0 {
		t.Fatal("client reported a Certificate message it did not send")
	}
}

func TestTLS13CertificateMessageSizeAfterFailedHandshake(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	serverRaw.SetDeadline(deadline)
	clientRaw.SetDeadline(deadline)
	server := Server(serverRaw, &Config{
		Certificates: certificates,
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	})
	client := Client(clientRaw, &Config{
		RootCAs:                 roots,
		ServerName:              "localhost",
		MinVersion:              VersionTLS13,
		MaxVersion:              VersionTLS13,
		RequestedTrustAnchorIDs: [][]byte{{0x2c}},
	})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	if err := client.Handshake(); err == nil {
		t.Fatal("unmatched trust anchor did not fail")
	}
	clientRaw.Close()
	if err := <-serverResult; err == nil {
		t.Fatal("server accepted failed handshake")
	}
	state := server.ConnectionState()
	if state.HandshakeComplete || state.LocalCertificateMessageBytes == 0 {
		t.Fatalf("failed handshake was counted as complete or sent no Certificate: complete=%t bytes=%d",
			state.HandshakeComplete, state.LocalCertificateMessageBytes)
	}
}

func TestTLS13CertificateMessageSizeOnResumption(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	serverConfig := &Config{
		Certificates: certificates[:1],
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	}
	clientConfig := &Config{
		RootCAs:            roots,
		ServerName:         "localhost",
		MinVersion:         VersionTLS13,
		MaxVersion:         VersionTLS13,
		ClientSessionCache: NewLRUClientSessionCache(2),
	}
	connect := func() (ConnectionState, ConnectionState) {
		t.Helper()
		serverRaw, clientRaw := net.Pipe()
		defer serverRaw.Close()
		defer clientRaw.Close()
		deadline := time.Now().Add(10 * time.Second)
		serverRaw.SetDeadline(deadline)
		clientRaw.SetDeadline(deadline)
		server := Server(serverRaw, serverConfig)
		client := Client(clientRaw, clientConfig)
		type result struct {
			state ConnectionState
			err   error
		}
		serverResult := make(chan result, 1)
		go func() {
			if err := server.Handshake(); err != nil {
				serverResult <- result{err: err}
				return
			}
			_, err := server.Write([]byte{'x'})
			serverResult <- result{state: server.ConnectionState(), err: err}
		}()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		var payload [1]byte
		if _, err := client.Read(payload[:]); err != nil || payload[0] != 'x' {
			t.Fatalf("could not consume ticket and application data: %x, %v", payload, err)
		}
		clientState := client.ConnectionState()
		clientRaw.Close()
		completed := <-serverResult
		if completed.err != nil {
			t.Fatal(completed.err)
		}
		return completed.state, clientState
	}
	firstServer, firstClient := connect()
	if firstServer.DidResume || firstServer.LocalCertificateMessageBytes == 0 ||
		firstClient.DidResume || !firstClient.HandshakeComplete {
		t.Fatal("first connection did not establish a full TLS handshake")
	}
	secondServer, secondClient := connect()
	if !secondServer.HandshakeComplete || !secondClient.HandshakeComplete ||
		!secondServer.DidResume || !secondClient.DidResume ||
		secondServer.LocalCertificateMessageBytes != 0 ||
		secondClient.LocalCertificateMessageBytes != 0 {
		t.Fatalf("resumed handshake reported Certificate bytes: server=%+v client=%+v",
			secondServer, secondClient)
	}
}
