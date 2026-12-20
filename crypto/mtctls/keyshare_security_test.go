// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"net"
	"testing"
	"time"
)

func TestDefaultClientKeyShares(t *testing.T) {
	config := &Config{ServerName: "localhost", MinVersion: VersionTLS13}
	client := Client(nil, config)
	hello, keys, _, err := client.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello.keyShares) != 2 ||
		hello.keyShares[0].group != X25519MLKEM768 ||
		hello.keyShares[1].group != CurveP384 ||
		len(keys) != 2 || keys[X25519MLKEM768] == nil || keys[CurveP384] == nil {
		t.Fatalf("unexpected default key shares: %#v", hello.keyShares)
	}
	if !precedes(hello.supportedCurves, CurveP384, X25519) ||
		!precedes(hello.supportedCurves, CurveP521, CurveP256) {
		t.Fatalf("unexpected curve preference order: %v", hello.supportedCurves)
	}
}

func TestExplicitClientKeyShares(t *testing.T) {
	config := &Config{
		ServerName:       "localhost",
		MinVersion:       VersionTLS13,
		CurvePreferences: []CurveID{X25519MLKEM768, X25519, CurveP384},
	}
	client := Client(nil, config)
	hello, keys, _, err := client.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello.keyShares) != 2 ||
		hello.keyShares[0].group != X25519MLKEM768 ||
		hello.keyShares[1].group != X25519 ||
		len(keys) != 2 || keys[X25519] == nil {
		t.Fatalf("explicit curves changed the fallback: %#v", hello.keyShares)
	}
	if _, _, err := config.clientKeyShares(nil); err == nil {
		t.Fatal("empty curve list accepted")
	}
}

func TestClientKeySharesWithClassicalServer(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	for _, group := range []CurveID{CurveP384, CurveP521} {
		t.Run(group.String(), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverResult := make(chan error, 1)
			go func() {
				serverRaw, acceptErr := listener.Accept()
				if acceptErr != nil {
					serverResult <- acceptErr
					return
				}
				defer serverRaw.Close()
				serverRaw.SetDeadline(time.Now().Add(10 * time.Second))
				server := Server(serverRaw, &Config{
					Certificates:     []Certificate{certificates[0]},
					MinVersion:       VersionTLS13,
					MaxVersion:       VersionTLS13,
					CurvePreferences: []CurveID{group},
				})
				serverResult <- server.Handshake()
			}()
			clientRaw, err := net.DialTimeout("tcp", listener.Addr().String(), 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer clientRaw.Close()
			deadline := time.Now().Add(10 * time.Second)
			if err := clientRaw.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			client := Client(clientRaw, &Config{
				RootCAs: roots, ServerName: "localhost",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
			})
			clientErr := client.Handshake()
			state := client.ConnectionState()
			clientRaw.Close()
			serverErr := <-serverResult
			if clientErr != nil || serverErr != nil {
				t.Fatalf("handshake: client=%v server=%v", clientErr, serverErr)
			}
			if state.CurveID != group {
				t.Fatalf("negotiated group %v; want %v", state.CurveID, group)
			}
		})
	}
}

func precedes(curves []CurveID, before, after CurveID) bool {
	beforeIndex, afterIndex := -1, -1
	for index, curve := range curves {
		if curve == before {
			beforeIndex = index
		}
		if curve == after {
			afterIndex = index
		}
	}
	return beforeIndex >= 0 && afterIndex >= 0 && beforeIndex < afterIndex
}
