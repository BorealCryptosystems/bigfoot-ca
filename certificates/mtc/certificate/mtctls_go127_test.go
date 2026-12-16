// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"crypto/x509"
	"net"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func testMTCTLSHandshake(t *testing.T, der []byte, privateKey any, serverID []byte,
	trust Trust, requested [][]byte,
) error {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientRaw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientRaw.Close()
	serverRaw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer serverRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	clientRaw.SetDeadline(deadline)
	serverRaw.SetDeadline(deadline)
	server := mtctls.Server(serverRaw, &mtctls.Config{
		MinVersion: mtctls.VersionTLS13,
		MaxVersion: mtctls.VersionTLS13,
		Certificates: []mtctls.Certificate{{
			Certificate:   [][]byte{der},
			PrivateKey:    privateKey,
			Leaf:          leaf,
			TrustAnchorID: serverID,
		}},
	})
	client := mtctls.Client(clientRaw, &mtctls.Config{
		MinVersion:              mtctls.VersionTLS13,
		MaxVersion:              mtctls.VersionTLS13,
		ServerName:              "example.test",
		InsecureSkipVerify:      true,
		RequestedTrustAnchorIDs: requested,
		VerifyConnection: func(state mtctls.ConnectionState) error {
			return VerifyTLSStandalonePeer(state, trust)
		},
	})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	clientErr := client.Handshake()
	clientRaw.Close()
	serverErr := <-serverResult
	if clientErr != nil {
		return clientErr
	}
	return serverErr
}

func TestMTCTLSTrustAnchorNegotiationAndProof(t *testing.T) {
	der, trust, _, _, key := testSignedStandaloneAt(t, time.Now())
	if err := testMTCTLSHandshake(t, der, key, trust.CAID,
		trust, [][]byte{trust.CAID}); err != nil {
		t.Fatalf("MTC proof with matching TLS trust anchor was rejected: %v", err)
	}
	otherID := append([]byte(nil), trust.CAID...)
	otherID[len(otherID)-1] ^= 1
	if err := testMTCTLSHandshake(t, der, key, trust.CAID,
		trust, [][]byte{otherID}); err == nil {
		t.Fatal("accepted a TLS trust anchor that does not match the MTC issuer")
	}
	if err := testMTCTLSHandshake(t, der, key, otherID,
		trust, [][]byte{otherID}); err == nil {
		t.Fatal("accepted a forged TLS trust anchor ID for an MTC issuer")
	}
	invalidTrust := trust
	invalidTrust.CAID = otherID
	if err := testMTCTLSHandshake(t, der, key, otherID, invalidTrust,
		[][]byte{invalidTrust.CAID}); err == nil {
		t.Fatalf("MTC proof was not checked against the configured CA: %v", err)
	}
}
