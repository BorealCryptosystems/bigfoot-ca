// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	standardtls "crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testTrustAnchorCertificates(t *testing.T) ([]Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
		rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	var certificates []Certificate
	for i, id := range []byte{0x2a, 0x2b} {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leafTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{
				x509.ExtKeyUsageServerAuth,
				x509.ExtKeyUsageClientAuth,
			},
			DNSNames: []string{"localhost"},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate,
			root, &leafKey.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(leafDER)
		if err != nil {
			t.Fatal(err)
		}
		certificates = append(certificates, Certificate{
			Certificate:   [][]byte{leafDER, rootDER},
			PrivateKey:    leafKey,
			Leaf:          leaf,
			TrustAnchorID: []byte{id},
		})
	}
	return certificates, roots
}

func testTrustAnchorPair(t *testing.T, requested []byte) (ConnectionState, error) {
	t.Helper()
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
		RequestedTrustAnchorIDs: [][]byte{requested},
	})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	err := client.Handshake()
	state := client.ConnectionState()
	clientRaw.Close()
	<-serverResult
	return state, err
}

func TestTrustAnchorHandshakeSelectsCertificate(t *testing.T) {
	state, err := testTrustAnchorPair(t, []byte{0x2b})
	if err != nil {
		t.Fatal(err)
	}
	if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].SerialNumber.Int64() != 3 {
		t.Fatal("server did not present the requested certification path")
	}
	if len(state.AvailableTrustAnchorIDs) != 2 {
		t.Fatal("server did not advertise its available trust anchors")
	}
}

func TestTrustAnchorHandshakeRejectsUnmatchedFallback(t *testing.T) {
	state, err := testTrustAnchorPair(t, []byte{0x2c})
	if err == nil {
		t.Fatal("accepted a fallback certificate without a matching marker")
	}
	if len(state.AvailableTrustAnchorIDs) != 2 {
		t.Fatal("lost recovery hints after certificate refusal")
	}
}

func testClientTrustAnchorPair(t *testing.T, requested,
	groupPattern []byte,
) (ConnectionState, error) {
	t.Helper()
	certificates, roots := testTrustAnchorCertificates(t)
	if groupPattern != nil {
		certificates[1].TrustAnchorGroupPatterns = [][]byte{groupPattern}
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
	serverRaw, err := listener.Accept()
	if err != nil {
		clientRaw.Close()
		t.Fatal(err)
	}
	defer serverRaw.Close()
	defer clientRaw.Close()
	deadline := time.Now().Add(10 * time.Second)
	serverRaw.SetDeadline(deadline)
	clientRaw.SetDeadline(deadline)
	server := Server(serverRaw, &Config{
		Certificates:                  certificates[:1],
		ClientAuth:                    RequireAndVerifyClientCert,
		ClientCAs:                     roots,
		RequestedClientTrustAnchorIDs: [][]byte{requested},
		VerifyConnection: func(state ConnectionState) error {
			if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) == 0 {
				return errors.New("unvalidated client trust anchor")
			}
			return nil
		},
		MinVersion: VersionTLS13,
		MaxVersion: VersionTLS13,
	})
	client := Client(clientRaw, &Config{
		Certificates: certificates,
		RootCAs:      roots,
		ServerName:   "localhost",
		MinVersion:   VersionTLS13,
		MaxVersion:   VersionTLS13,
	})
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	clientErr := client.Handshake()
	state := server.ConnectionState()
	clientRaw.Close()
	serverErr := <-serverResult
	if clientErr != nil {
		return state, clientErr
	}
	return state, serverErr
}

func TestClientTrustAnchorHandshakeSelectsCertificate(t *testing.T) {
	state, err := testClientTrustAnchorPair(t, []byte{0x2b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !state.PeerTrustAnchorMatched || len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].SerialNumber.Int64() != 3 {
		t.Fatal("client did not present the requested certification path")
	}
}

func TestClientTrustAnchorHandshakeRejectsUnmatchedCertificate(t *testing.T) {
	_, err := testClientTrustAnchorPair(t, []byte{0x2c}, nil)
	if err == nil || !strings.Contains(err.Error(), "client didn't provide a certificate") {
		t.Fatalf("unexpected result for unmatched client certification path: %v", err)
	}
}

func TestClientTrustAnchorGroupHandshake(t *testing.T) {
	pattern := []byte{0x2b, 0x2b, 2, 2, 8, 8, 23, 0x80}
	state, err := testClientTrustAnchorPair(t,
		[]byte{0x2b, 2, 8, 42}, pattern)
	if err != nil || !state.PeerTrustAnchorMatched ||
		len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].SerialNumber.Int64() != 3 {
		t.Fatalf("client group path was not selected: %v", err)
	}
	if _, err := testClientTrustAnchorPair(t,
		[]byte{0x2b, 2, 8, 22}, pattern); err == nil {
		t.Fatal("client group accepted a landmark below its range")
	}
}

func TestTrustAnchorClientRejectsDowngradeAndMissingVerifier(t *testing.T) {
	first, second := net.Pipe()
	defer first.Close()
	defer second.Close()
	for _, tc := range []struct {
		name   string
		config *Config
		want   string
	}{
		{
			name: "TLS 1.2 allowed",
			config: &Config{
				ServerName:              "localhost",
				MinVersion:              VersionTLS12,
				MaxVersion:              VersionTLS13,
				RequestedTrustAnchorIDs: [][]byte{{0x2a}},
			},
			want: "requires TLS 1.3 as the minimum version",
		},
		{
			name: "PKIX disabled without verifier",
			config: &Config{
				InsecureSkipVerify:      true,
				MinVersion:              VersionTLS13,
				RequestedTrustAnchorIDs: [][]byte{{0x2a}},
			},
			want: "requires a connection verifier",
		},
		{
			name: "ECH configured",
			config: &Config{
				ServerName:                     "localhost",
				MinVersion:                     VersionTLS13,
				RequestedTrustAnchorIDs:        [][]byte{{0x2a}},
				EncryptedClientHelloConfigList: []byte{1},
			},
			want: "with QUIC or ECH is not supported",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connection := Client(first, tc.config)
			if _, _, _, err := connection.makeClientHello(); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unsafe trust anchor configuration was not refused: %v", err)
			}
		})
	}
}

func TestTrustAnchorClientRejectsQUIC(t *testing.T) {
	first, second := net.Pipe()
	defer first.Close()
	defer second.Close()
	connection := Client(first, &Config{
		ServerName:              "localhost",
		MinVersion:              VersionTLS13,
		RequestedTrustAnchorIDs: [][]byte{{0x2a}},
	})
	connection.quic = &quicState{}
	if _, _, _, err := connection.makeClientHello(); err == nil ||
		!strings.Contains(err.Error(), "with QUIC or ECH is not supported") {
		t.Fatalf("unqualified QUIC trust-anchor path was accepted: %v", err)
	}
}

func TestTrustAnchorServerRejectsTLS12Client(t *testing.T) {
	certificates, roots := testTrustAnchorCertificates(t)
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
	serverRaw.SetDeadline(deadline)
	clientRaw.SetDeadline(deadline)
	server := Server(serverRaw, &Config{
		Certificates:                  certificates[:1],
		RequestedClientTrustAnchorIDs: [][]byte{{0x2a}},
		ClientAuth:                    RequestClientCert,
		VerifyConnection: func(ConnectionState) error {
			return errors.New("unexpected verifier call")
		},
		MinVersion: VersionTLS12,
		MaxVersion: VersionTLS13,
	})
	client := standardtls.Client(clientRaw, &standardtls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: standardtls.VersionTLS12,
		MaxVersion: standardtls.VersionTLS12,
	})
	serverResult := make(chan error, 1)
	go func() {
		handshakeErr := server.Handshake()
		serverRaw.Close()
		serverResult <- handshakeErr
	}()
	_ = client.Handshake()
	if err := <-serverResult; err == nil ||
		!strings.Contains(err.Error(), "trust_anchors requires TLS 1.3") {
		t.Fatalf("TLS 1.2 client was not rejected for trust_anchors: %v", err)
	}
}

func TestTrustAnchorServerRequiresClientVerifier(t *testing.T) {
	first, second := net.Pipe()
	defer first.Close()
	defer second.Close()
	server := Server(first, &Config{
		ClientAuth:                    RequireAnyClientCert,
		RequestedClientTrustAnchorIDs: [][]byte{{0x2a}},
		MinVersion:                    VersionTLS13,
	})
	if err := server.Handshake(); err == nil ||
		!strings.Contains(err.Error(), "requires a certificate request and connection verifier") {
		t.Fatalf("unverified trust-anchor client auth was accepted: %v", err)
	}
}

// Check the server's first flight. The complete GREASE handshake is also
// exercised by a browser, which generates the extension itself.
func TestTrustAnchorServerECHOffer(t *testing.T) {
	certs, roots := testTrustAnchorCertificates(t)
	outer := []byte{byte(outerECHExt), 0, 1, 0, 1, 42, 0, 1, 1, 0, 1, 2}
	for _, tc := range []struct {
		name       string
		offer      []byte
		configured bool
		want       byte
	}{
		{"ignored outer", outer, false, byte(recordTypeHandshake)},
		{"inner", []byte{byte(innerECHExt)}, false, byte(recordTypeAlert)},
		{"malformed", outer[:5], false, byte(recordTypeAlert)},
		{"configured", outer, true, byte(recordTypeAlert)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			deadline := time.Now().Add(5 * time.Second)
			a.SetDeadline(deadline)
			b.SetDeadline(deadline)
			cfg := &Config{Certificates: certs, MinVersion: VersionTLS13}
			if tc.configured {
				cfg.GetEncryptedClientHelloKeys = func(*ClientHelloInfo) ([]EncryptedClientHelloKey, error) {
					return nil, nil
				}
			}
			server := Server(a, cfg)
			client := Client(b, &Config{
				RootCAs:                 roots,
				ServerName:              "localhost",
				MinVersion:              VersionTLS13,
				RequestedTrustAnchorIDs: [][]byte{{0x2a}},
			})
			hello, _, _, err := client.makeClientHello()
			if err != nil {
				t.Fatal(err)
			}
			hello.encryptedClientHello = tc.offer
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			if _, err := client.writeHandshakeRecord(hello, nil); err != nil {
				t.Fatal(err)
			}
			var first [1]byte
			_, err = b.Read(first[:])
			b.Close()
			serverErr := <-done
			if err != nil || first[0] != tc.want {
				t.Fatalf("first record %d, want %d, read %v, server %v", first[0], tc.want, err, serverErr)
			}
		})
	}
}
