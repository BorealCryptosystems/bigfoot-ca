// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: BSD-3-Clause

package tls

import (
	"net"
	"testing"
	"time"
)

func TestTrustAnchorGroupPatternBounds(t *testing.T) {
	// MTC-09 example: CA 32473.100, log 8, relative landmark 23.
	pattern := []byte{
		0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59,
		100, 100, 2, 2, 8, 8, 23, 0x80,
	}
	tests := []struct {
		name    string
		pattern []byte
		id      []byte
		match   bool
	}{
		{"same landmark", pattern, []byte{0x81, 0xfd, 0x59, 100, 2, 8, 23}, true},
		{"newer landmark", pattern, []byte{0x81, 0xfd, 0x59, 100, 2, 8, 42}, true},
		{"older landmark", pattern, []byte{0x81, 0xfd, 0x59, 100, 2, 8, 22}, false},
		{"wrong log", pattern, []byte{0x81, 0xfd, 0x59, 100, 2, 9, 42}, false},
		{"wrong CA", pattern, []byte{0x81, 0xfd, 0x59, 101, 2, 8, 42}, false},
		{"wrong arity", pattern, []byte{0x81, 0xfd, 0x59, 100, 2, 8}, false},
		{"malformed range", []byte{2, 1}, []byte{2}, false},
		{"truncated", []byte{2, 2, 0x81}, []byte{2, 2}, false},
		{"nonminimal", []byte{0x80, 2}, []byte{2}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := groupPatternMatches(test.pattern, test.id); got != test.match {
				t.Fatalf("group pattern match = %v, want %v", got, test.match)
			}
		})
	}
}

func TestTrustAnchorGroupHandshakeMarker(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	// The second path's anchor is in groups 43.2.8.{23-}.
	certificates[1].TrustAnchorGroupPatterns = [][]byte{{
		0x2b, 0x2b, 2, 2, 8, 8, 23, 0x80,
	}}
	connect := func(id []byte) (ConnectionState, error) {
		serverRaw, clientRaw := net.Pipe()
		defer serverRaw.Close()
		defer clientRaw.Close()
		deadline := time.Now().Add(5 * time.Second)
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
			RequestedTrustAnchorIDs: [][]byte{id},
		})
		serverResult := make(chan error, 1)
		go func() { serverResult <- server.Handshake() }()
		err := client.Handshake()
		state := client.ConnectionState()
		clientRaw.Close()
		<-serverResult
		return state, err
	}
	state, err := connect([]byte{0x2b, 2, 8, 42})
	if err != nil || !state.PeerTrustAnchorMatched ||
		len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].SerialNumber.Int64() != 3 {
		t.Fatalf("group-only handshake did not select second path: %v", err)
	}
	for _, id := range [][]byte{
		{0x2b, 2, 8, 22},
		{0x2b, 2, 9, 42},
		{0x2c, 2, 8, 42},
	} {
		if _, err := connect(id); err == nil {
			t.Fatalf("out-of-range group %x was accepted", id)
		}
	}
}
