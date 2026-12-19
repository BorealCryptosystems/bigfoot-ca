// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestClassicTLS13HandshakeWithoutTrustAnchorIDs(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	for _, configuredID := range []bool{false, true} {
		name := "plain certificate"
		if configuredID {
			name = "server has optional ID"
		}
		t.Run(name, func(t *testing.T) {
			certificate := certificates[0]
			if !configuredID {
				certificate.TrustAnchorID = nil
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
				Certificates: []Certificate{certificate},
				MinVersion:   VersionTLS13,
				MaxVersion:   VersionTLS13,
			})
			client := Client(clientRaw, &Config{
				RootCAs: roots, ServerName: "localhost",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
			})
			serverResult := make(chan error, 1)
			go func() { serverResult <- server.Handshake() }()
			clientErr := client.Handshake()
			state := client.ConnectionState()
			clientRaw.Close()
			serverErr := <-serverResult
			if clientErr != nil || serverErr != nil {
				t.Fatalf("classic TLS handshake: client=%v server=%v", clientErr, serverErr)
			}
			if state.Version != VersionTLS13 || len(state.PeerCertificates) != 2 ||
				!bytes.Equal(state.PeerCertificates[0].Raw, certificates[0].Certificate[0]) ||
				state.PeerTrustAnchorMatched ||
				len(state.RequestedTrustAnchorIDs) != 0 ||
				len(state.AvailableTrustAnchorIDs) != 0 {
				t.Fatal("classic TLS handshake negotiated Trust Anchor IDs")
			}
		})
	}
}
