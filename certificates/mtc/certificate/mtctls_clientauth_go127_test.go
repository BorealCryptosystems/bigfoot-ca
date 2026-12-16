// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/x509"
	"net"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func testMTCClientAuthentication(t *testing.T, requestedClientID []byte,
	corruptClientTrust bool,
) error {
	t.Helper()
	serverDER, serverTrust, _, _, serverKey := testSignedStandaloneForPurpose(
		t, time.Now(), x509.ExtKeyUsageServerAuth)
	clientDER, clientTrust, _, _, clientKey := testSignedStandaloneForPurpose(
		t, time.Now(), x509.ExtKeyUsageClientAuth)
	if corruptClientTrust {
		clientTrust.MirrorID = append([]byte(nil), clientTrust.MirrorID...)
		clientTrust.MirrorID[len(clientTrust.MirrorID)-1] ^= 1
	}
	serverLeaf, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	clientLeaf, err := x509.ParseCertificate(clientDER)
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
			Certificate: [][]byte{serverDER}, PrivateKey: serverKey,
			Leaf: serverLeaf, TrustAnchorID: serverTrust.CAID,
		}},
		ClientAuth:                    mtctls.RequireAnyClientCert,
		RequestedClientTrustAnchorIDs: [][]byte{requestedClientID},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) != 1 {
				return ErrCertificate
			}
			_, verifyErr := VerifyStandalone(state.PeerCertificates[0].Raw, clientTrust)
			return verifyErr
		},
	})
	client := mtctls.Client(clientRaw, &mtctls.Config{
		MinVersion: mtctls.VersionTLS13,
		MaxVersion: mtctls.VersionTLS13,
		ServerName: "example.test", InsecureSkipVerify: true,
		RequestedTrustAnchorIDs: [][]byte{serverTrust.CAID},
		Certificates: []mtctls.Certificate{{
			Certificate: [][]byte{clientDER}, PrivateKey: clientKey,
			Leaf: clientLeaf, TrustAnchorID: clientTrust.CAID,
		}},
		VerifyConnection: func(state mtctls.ConnectionState) error {
			if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) != 1 ||
				len(state.RequestedTrustAnchorIDs) != 1 ||
				!bytes.Equal(state.RequestedTrustAnchorIDs[0], serverTrust.CAID) {
				return ErrCertificate
			}
			_, verifyErr := VerifyStandalone(state.PeerCertificates[0].Raw, serverTrust)
			return verifyErr
		},
	})
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.Handshake() }()
	clientErr := client.Handshake()
	clientRaw.Close()
	serverErr := <-serverResult
	if clientErr != nil {
		return clientErr
	}
	return serverErr
}

func TestMTCTLSClientAuthentication(t *testing.T) {
	validID := []byte{0x81, 0xfd, 0x59, 1}
	if err := testMTCClientAuthentication(t, validID, false); err != nil {
		t.Fatalf("MTC client authentication failed: %v", err)
	}
	invalidID := append([]byte(nil), validID...)
	invalidID[len(invalidID)-1] ^= 1
	if err := testMTCClientAuthentication(t, invalidID, false); err == nil {
		t.Fatal("server accepted a client without the requested MTC trust anchor")
	}
	if err := testMTCClientAuthentication(t, validID, true); err == nil {
		t.Fatal("server accepted a client with an invalid MTC cosigner identity")
	}
}
