// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTrustAnchorRecoveryUsesOnlyLocalTrust(t *testing.T) {
	available := [][]byte{{0x2a}, {0x2b}}
	if id := recoveryTrustAnchorID(available, [][]byte{{0x2b}},
		[][]byte{{0x2c}}); len(id) != 1 || id[0] != 0x2b {
		t.Fatalf("did not select the locally trusted available ID: %x", id)
	}
	if id := recoveryTrustAnchorID(available, [][]byte{{0x2c}}, nil); id != nil {
		t.Fatalf("selected an untrusted server-announced ID: %x", id)
	}
	if id := recoveryTrustAnchorID(available, [][]byte{{0x2a}},
		[][]byte{{0x2a}}); id != nil {
		t.Fatalf("retried an already requested ID: %x", id)
	}
}

func TestTrustAnchorRecoveryRejectsOversizedLocalList(t *testing.T) {
	ids := make([][]byte, 32768)
	for i := range ids {
		ids[i] = []byte{0x2a}
	}
	_, err := (&Dialer{Config: &Config{
		RecoveryTrustAnchorIDs: ids,
	}}).DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "exceeds 65535") {
		t.Fatalf("oversized recovery list was not rejected before dialing: %v", err)
	}
}

func TestTrustAnchorDialerRecoversOnce(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	results := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			raw, acceptErr := listener.Accept()
			if acceptErr != nil {
				results <- acceptErr
				return
			}
			raw.SetDeadline(time.Now().Add(10 * time.Second))
			server := Server(raw, &Config{
				Certificates: certificates,
				MinVersion:   VersionTLS13,
				MaxVersion:   VersionTLS13,
			})
			results <- server.Handshake()
			raw.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := (&Dialer{Config: &Config{
		RootCAs:                 roots,
		ServerName:              "localhost",
		MinVersion:              VersionTLS13,
		MaxVersion:              VersionTLS13,
		RequestedTrustAnchorIDs: [][]byte{{0x2c}},
		RecoveryTrustAnchorIDs:  [][]byte{{0x2b}},
	}}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("one permitted recovery failed: %v", err)
	}
	state := connection.(*Conn).ConnectionState()
	connection.Close()
	if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].SerialNumber.Int64() != 3 {
		t.Fatal("recovery did not select the trusted second path")
	}
	if first, second := <-results, <-results; first == nil || second != nil {
		t.Fatalf("unexpected first/retry handshake results: %v, %v", first, second)
	}
}
