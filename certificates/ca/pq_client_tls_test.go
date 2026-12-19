// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testMLDSA87TLSCertificate(t *testing.T) (*tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(31),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

func TestPQClientTLSProfileConfigurationAndRefusals(t *testing.T) {
	certificate, root := testMLDSA87TLSCertificate(t)
	current := certificate
	server := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return current, nil
	}}
	if err := configureStrictClientAuth(server, []*x509.Certificate{root}); err != nil {
		t.Fatal(err)
	}
	if err := configurePQClientTLSProfile(server); err != nil {
		t.Fatalf("ML-DSA-87 server certificate rejected: %v", err)
	}
	if server.MinVersion != tls.VersionTLS13 || server.MaxVersion != tls.VersionTLS13 ||
		len(server.CurvePreferences) != 1 || server.CurvePreferences[0] != tls.SecP384r1MLKEM1024 ||
		!server.SessionTicketsDisabled || server.VerifyConnection == nil {
		t.Fatal("PQ TLS profile does not constrain the listener")
	}
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	current = &tls.Certificate{Certificate: certificate.Certificate, PrivateKey: otherKey}
	if _, err := server.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("renewed server identity with a mismatched key was accepted")
	}
	if err := configurePQClientTLSProfile(&tls.Config{}); err == nil {
		t.Fatal("PQ profile accepted an unconfigured server")
	}
}

func TestPQClientTLSProfileNegotiationRefusals(t *testing.T) {
	_, root := testMLDSA87TLSCertificate(t)
	state := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CipherSuite:      tls.TLS_AES_256_GCM_SHA384,
		CurveID:          tls.SecP384r1MLKEM1024,
		PeerCertificates: []*x509.Certificate{root},
		VerifiedChains:   [][]*x509.Certificate{{root}},
	}
	if err := verifyPQClientTLSConnection(state); err != nil {
		t.Fatalf("exact PQ negotiation rejected: %v", err)
	}
	checks := map[string]func(*tls.ConnectionState){
		"TLS 1.2":           func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"AES-128":           func(s *tls.ConnectionState) { s.CipherSuite = tls.TLS_AES_128_GCM_SHA256 },
		"classical group":   func(s *tls.ConnectionState) { s.CurveID = tls.CurveP384 },
		"resumed session":   func(s *tls.ConnectionState) { s.DidResume = true },
		"no verified chain": func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"wrong client key": func(s *tls.ConnectionState) {
			invalid := &x509.Certificate{PublicKey: nil}
			s.PeerCertificates = []*x509.Certificate{invalid}
			s.VerifiedChains = [][]*x509.Certificate{{invalid}}
		},
	}
	for name, change := range checks {
		t.Run(name, func(t *testing.T) {
			candidate := state
			change(&candidate)
			if err := verifyPQClientTLSConnection(candidate); err == nil {
				t.Fatal("incompatible TLS negotiation accepted")
			}
		})
	}
}

func TestPQClientTLSProfileRequiresStrictOption(t *testing.T) {
	_, err := New(&config.Config{
		Address: "127.0.0.1:9000", ACMEAddress: "127.0.0.1:9001",
		ACMEPublicURL:      "https://ca.example.test:9001",
		PQClientTLSProfile: true,
	})
	if err == nil || !strings.Contains(err.Error(), "requires strict HTTPS") {
		t.Fatalf("PQ profile accepted without strict client authentication: %v", err)
	}
}

func TestPQClientTLSProfileRealGoHandshakeRejectsAES128(t *testing.T) {
	identity, root := testMLDSA87TLSCertificate(t)
	serverConfig := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return identity, nil
	}}
	if err := configureStrictClientAuth(serverConfig, []*x509.Certificate{root}); err != nil {
		t.Fatal(err)
	}
	if err := configurePQClientTLSProfile(serverConfig); err != nil {
		t.Fatal(err)
	}
	verified := make(chan tls.ConnectionState, 1)
	check := serverConfig.VerifyConnection
	serverConfig.VerifyConnection = func(state tls.ConnectionState) error {
		verified <- state
		return check(state)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	clientConfig := &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{*identity},
		ServerName: "localhost", MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		done <- tls.Server(connection, serverConfig).Handshake()
	}()
	client, clientErr := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second},
		"tcp", listener.Addr().String(), clientConfig)
	if client != nil {
		defer client.Close()
	}
	serverErr := <-done
	select {
	case state := <-verified:
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.SecP384r1MLKEM1024 {
			t.Fatalf("unexpected negotiated TLS state: version %d, group %d", state.Version, state.CurveID)
		}
		if state.CipherSuite == tls.TLS_AES_128_GCM_SHA256 && serverErr == nil {
			t.Fatal("AES-128 was accepted by the PQ profile")
		}
		if state.CipherSuite == tls.TLS_AES_128_GCM_SHA256 && client != nil {
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := client.Read(make([]byte, 1)); err == nil {
				t.Fatal("client read application data after AES-128 refusal")
			}
		}
		if state.CipherSuite == tls.TLS_AES_256_GCM_SHA384 && (serverErr != nil || clientErr != nil) {
			t.Fatalf("compatible AES-256 handshake failed: server %v, client %v", serverErr, clientErr)
		}
	default:
		t.Fatalf("PQ predicate was not reached: server %v, client %v", serverErr, clientErr)
	}
}
