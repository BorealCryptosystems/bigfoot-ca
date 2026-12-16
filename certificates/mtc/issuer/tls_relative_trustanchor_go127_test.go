// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package issuer

import (
	"crypto/ed25519"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func testLandmarkRelativeTrustAnchorTLS(t *testing.T, der []byte,
	private ed25519.PrivateKey, trust certificate.Trust,
	subtree certificate.TrustedSubtree,
) {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	anchorID, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, subtree.LandmarkNumber())
	if err != nil {
		t.Fatal(err)
	}
	connect := func(requested []byte) error {
		listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		defer listener.Close()
		clientRaw, dialErr := net.Dial("tcp", listener.Addr().String())
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer clientRaw.Close()
		serverRaw, acceptErr := listener.Accept()
		if acceptErr != nil {
			t.Fatal(acceptErr)
		}
		defer serverRaw.Close()
		deadline := time.Now().Add(10 * time.Second)
		clientRaw.SetDeadline(deadline)
		serverRaw.SetDeadline(deadline)
		server := mtctls.Server(serverRaw, &mtctls.Config{
			Certificates: []mtctls.Certificate{{
				Certificate:   [][]byte{der},
				PrivateKey:    private,
				Leaf:          leaf,
				TrustAnchorID: anchorID,
			}},
			MinVersion: mtctls.VersionTLS13,
			MaxVersion: mtctls.VersionTLS13,
		})
		client := mtctls.Client(clientRaw, &mtctls.Config{
			MinVersion:              mtctls.VersionTLS13,
			MaxVersion:              mtctls.VersionTLS13,
			ServerName:              "example.test",
			InsecureSkipVerify:      true,
			RequestedTrustAnchorIDs: [][]byte{requested},
			VerifyConnection: func(state mtctls.ConnectionState) error {
				return certificate.VerifyTLSLandmarkRelativePeer(state, trust, subtree)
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
	if err := connect(anchorID); err != nil {
		t.Fatalf("landmark-relative trust anchor handshake failed: %v", err)
	}
	if err := connect(trust.CAID); err == nil {
		t.Fatal("landmark-relative certificate accepted the standalone CA ID")
	}
	otherID := append([]byte(nil), anchorID...)
	otherID[len(otherID)-1] ^= 1
	if err := connect(otherID); err == nil {
		t.Fatal("landmark-relative certificate accepted a wrong trust anchor ID")
	}
}
