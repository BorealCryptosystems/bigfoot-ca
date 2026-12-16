// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func TestMTCTLSRecoveryValidatesMTCProof(t *testing.T) {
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
	serverResults := make(chan error, 2)
	go func() {
		for range 2 {
			raw, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverResults <- acceptErr
				return
			}
			raw.SetDeadline(time.Now().Add(10 * time.Second))
			server := mtctls.Server(raw, &mtctls.Config{
				MinVersion: mtctls.VersionTLS13,
				MaxVersion: mtctls.VersionTLS13,
				Certificates: []mtctls.Certificate{{
					Certificate: [][]byte{der}, PrivateKey: key,
					Leaf: leaf, TrustAnchorID: trust.CAID,
				}},
			})
			serverResults <- server.Handshake()
			raw.Close()
		}
	}()
	wrongID := append([]byte(nil), trust.CAID...)
	wrongID[len(wrongID)-1] ^= 1
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := (&mtctls.Dialer{Config: &mtctls.Config{
		MinVersion: mtctls.VersionTLS13,
		MaxVersion: mtctls.VersionTLS13,
		ServerName: "example.test", InsecureSkipVerify: true,
		RequestedTrustAnchorIDs: [][]byte{wrongID},
		RecoveryTrustAnchorIDs:  [][]byte{trust.CAID},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) != 1 ||
				len(state.RequestedTrustAnchorIDs) != 1 ||
				!bytes.Equal(state.RequestedTrustAnchorIDs[0], trust.CAID) {
				return ErrCertificate
			}
			_, verifyErr := VerifyStandalone(state.PeerCertificates[0].Raw, trust)
			return verifyErr
		},
	}}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("MTC recovery failed: %v", err)
	}
	connection.Close()
	first, second := <-serverResults, <-serverResults
	if first == nil || second != nil {
		t.Fatalf("unexpected first and recovered handshakes: %v, %v", first, second)
	}
}
