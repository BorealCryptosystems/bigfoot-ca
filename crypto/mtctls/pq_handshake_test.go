// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type pqTestCA struct {
	root *x509.Certificate
	key  crypto.Signer
}

func pqTestLimits() composite.DERLimits {
	return composite.DERLimits{
		MaxBytes:    composite.MaxTransportChainDERBytes,
		MaxDepth:    32,
		MaxElements: 10000,
	}
}

func pqTestParse(t *testing.T, der []byte, err error) *x509.Certificate {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newPQTestCA(t *testing.T, key crypto.Signer, now time.Time) pqTestCA {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Loopback TLS root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	var der []byte
	var err error
	if _, ok := key.Public().(*slhdsa.PublicKey); ok {
		der, err = composite.CreateSLHCertificateFromIssuer(template, nil, key.Public(), key, pqTestLimits())
	} else {
		der, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	}
	return pqTestCA{root: pqTestParse(t, der, err), key: key}
}

func (ca pqTestCA) identity(t *testing.T, key crypto.Signer, serial int64) Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "loopback.example.invalid"},
		DNSNames:     []string{"loopback.example.invalid"},
		NotBefore:    ca.root.NotBefore,
		NotAfter:     ca.root.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	var der []byte
	var err error
	if _, ok := ca.key.Public().(*slhdsa.PublicKey); ok {
		der, err = composite.CreateSLHCertificateFromIssuer(template, ca.root.Raw, key.Public(), ca.key, pqTestLimits())
	} else if public, ok := key.Public().(*slhdsa.PublicKey); ok {
		der, err = composite.CreateSLHSubjectCertificateFromIssuer(template, ca.root.Raw, public, ca.key, pqTestLimits())
	} else {
		der, err = x509.CreateCertificate(rand.Reader, template, ca.root, key.Public(), ca.key)
	}
	return Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        pqTestParse(t, der, err),
	}
}

func (ca pqTestCA) pair(serverID, clientID Certificate, now time.Time) (*Config, *Config) {
	roots := x509.NewCertPool()
	roots.AddCert(ca.root)
	anchors := []*x509.Certificate{ca.root}
	server := &Config{
		MinVersion:             VersionTLS13,
		MaxVersion:             VersionTLS13,
		Certificates:           []Certificate{serverID},
		ClientAuth:             RequireAndVerifyClientCert,
		ClientCAs:              roots,
		ClientPathAnchors:      anchors,
		CipherSuitesTLS13:      []uint16{TLS_AES_256_GCM_SHA384},
		CurvePreferences:       []CurveID{SecP384r1MLKEM1024},
		SessionTicketsDisabled: true,
		Time:                   func() time.Time { return now },
	}
	client := &Config{
		MinVersion:        VersionTLS13,
		MaxVersion:        VersionTLS13,
		ServerName:        "loopback.example.invalid",
		Certificates:      []Certificate{clientID},
		RootCAs:           roots,
		ServerPathAnchors: anchors,
		CurvePreferences:  []CurveID{SecP384r1MLKEM1024},
		Time:              func() time.Time { return now },
	}
	return server, client
}

// Each TLS write consists of one or more complete records. Retain counts
// only, never ciphertext or key material. The selected AES-GCM suite appends
// a 16-byte tag after the TLS 1.3 inner content type.
type pqRecordCounter struct {
	net.Conn
	full int
	wait time.Duration
}

func (c *pqRecordCounter) Read(data []byte) (int, error) {
	start := time.Now()
	n, err := c.Conn.Read(data)
	c.wait += time.Since(start)
	return n, err
}

func (c *pqRecordCounter) Write(data []byte) (int, error) {
	const gcmTagBytes = 16
	for records := data; len(records) > 0; {
		if len(records) < recordHeaderLen {
			return 0, io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(records[3:5]))
		if n > len(records)-recordHeaderLen {
			return 0, io.ErrUnexpectedEOF
		}
		if recordType(records[0]) == recordTypeApplicationData && n == maxPlaintext+1+gcmTagBytes {
			c.full++
		}
		records = records[recordHeaderLen+n:]
	}
	start := time.Now()
	n, err := c.Conn.Write(data)
	c.wait += time.Since(start)
	return n, err
}

type pqHandshakeResult struct {
	state ConnectionState
	full  int
	err   error
}

func pqHandshakePair(t *testing.T, serverConfig, clientConfig *Config) (pqHandshakeResult, pqHandshakeResult) {
	t.Helper()
	return pqHandshakeWithin(t, serverConfig, clientConfig, 15*time.Second)
}

func pqHandshakeWithin(t *testing.T, serverConfig, clientConfig *Config, budget time.Duration) (pqHandshakeResult, pqHandshakeResult) {
	t.Helper()
	// Use a real loopback stream so a rejecting server can send an alert
	// while the client is still writing a fragmented CertificateVerify.
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Connection establishment remains bounded independently of signing.
	deadline := time.Now().Add(15 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Deadline: deadline}
	b, err := dialer.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.RemoteAddr().String() != b.LocalAddr().String() {
		t.Fatal("unexpected loopback connection")
	}
	start := time.Now()
	deadline = start.Add(budget)
	for _, conn := range []net.Conn{a, b} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	serverWire := &pqRecordCounter{Conn: a}
	clientWire := &pqRecordCounter{Conn: b}
	server := Server(serverWire, serverConfig)
	client := Client(clientWire, clientConfig)
	done := make(chan pqHandshakeResult, 1)
	go func() {
		err := server.Handshake()
		if err == nil {
			_, err = server.Write([]byte{1})
		}
		done <- pqHandshakeResult{state: server.ConnectionState(), full: serverWire.full, err: err}
	}()
	err = client.Handshake()
	if err == nil {
		var reply [1]byte
		if _, err = io.ReadFull(client, reply[:]); err == nil && reply[0] != 1 {
			err = errors.New("incorrect TLS application data")
		}
	}
	result := <-done
	// Socket time includes waiting for the other peer to finish its signature.
	t.Logf("handshake=%s socket-server=%s socket-client=%s", time.Since(start), serverWire.wait, clientWire.wait)
	return result, pqHandshakeResult{state: client.ConnectionState(), full: clientWire.full, err: err}
}

func checkPQPeer(t *testing.T, result pqHandshakeResult, peer Certificate, scheme SignatureScheme, root *x509.Certificate) {
	t.Helper()
	s := result.state
	if result.err != nil || !s.HandshakeComplete || s.DidResume || s.Version != VersionTLS13 ||
		s.CurveID != SecP384r1MLKEM1024 || s.CipherSuite != TLS_AES_256_GCM_SHA384 ||
		s.testingOnlyPeerSignatureAlgorithm != scheme {
		t.Fatalf("handshake failed or negotiated incompatible parameters, scheme %04x, error %v",
			uint16(s.testingOnlyPeerSignatureAlgorithm), result.err)
	}
	if len(s.PeerCertificates) != 1 || len(s.VerifiedChains) != 1 || len(s.VerifiedChains[0]) != 2 ||
		!s.VerifiedChains[0][1].Equal(root) || !s.VerifiedChains[0][0].Equal(s.PeerCertificates[0]) ||
		!bytes.Equal(s.PeerCertificates[0].Raw, peer.Certificate[0]) {
		t.Fatal("unexpected authenticated peer path")
	}
}

type timedHandshakeSigner struct {
	crypto.Signer
	duration time.Duration
}

func (s *timedHandshakeSigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	start := time.Now()
	signature, err := s.Signer.Sign(random, message, opts)
	s.duration += time.Since(start)
	return signature, err
}

func TestPQHandshakeSLHAll(t *testing.T) {
	now := time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)
	issuer, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ca := newPQTestCA(t, issuer, now)
	// Each leaf is signed by ML-DSA-44 so that only CertificateVerify
	// can span multiple full-size records. Both roles use the same
	// synthetic identity with both EKUs for this per-scheme test.
	for i, set := range []slhdsa.ParameterSet{
		slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHA2_192s,
		slhdsa.SHA2_192f, slhdsa.SHA2_256s, slhdsa.SHA2_256f,
		slhdsa.SHAKE_128s, slhdsa.SHAKE_128f, slhdsa.SHAKE_192s,
		slhdsa.SHAKE_192f, slhdsa.SHAKE_256s, slhdsa.SHAKE_256f,
	} {
		profile, err := slhdsa.ProfileFor(set, slhdsa.Pure)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(profile.String(), func(t *testing.T) {
			start := time.Now()
			key := newPathSLHKey(t, set, slhdsa.Pure)
			identity := ca.identity(t, key, int64(i+2))
			server, client := ca.pair(identity, identity, now)
			serverSigner := &timedHandshakeSigner{Signer: key}
			clientSigner := &timedHandshakeSigner{Signer: key}
			server.Certificates[0].PrivateKey = serverSigner
			client.Certificates[0].PrivateKey = clientSigner
			t.Logf("prepare=%s", time.Since(start))
			// Both CertificateVerify signatures depend on this fresh transcript.
			// The slow-host run completed all twelve pairs within 180 s each,
			// while seven exceeded 15 s. This is a functional test budget only.
			a, b := pqHandshakeWithin(t, server, client, 180*time.Second)
			t.Logf("sign-server=%s sign-client=%s", serverSigner.duration, clientSigner.duration)
			want := SignatureScheme(0x0911 + i)
			checkPQPeer(t, a, identity, want, ca.root)
			checkPQPeer(t, b, identity, want, ca.root)
			// Four handshake header bytes, two scheme bytes and two length bytes.
			full := (8 + profile.SignatureSize()) / maxPlaintext
			for _, got := range []pqHandshakeResult{a, b} {
				if got.state.LocalCertificateMessageBytes <= 0 || got.state.LocalCertificateMessageBytes >= maxPlaintext ||
					got.full != full {
					t.Fatalf("full TLS records = %d, expected %d for CertificateVerify", got.full, full)
				}
			}
		})
	}
}

func TestPQHandshakeIndependentPolicies(t *testing.T) {
	now := time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)
	ca := newPQTestCA(t, newPathSLHKey(t, slhdsa.SHA2_128f, slhdsa.Pure), now)
	serverID := ca.identity(t, newPathSLHKey(t, slhdsa.SHAKE_128f, slhdsa.Pure), 2)
	clientKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	clientID := ca.identity(t, clientKey, 3)
	server, client := ca.pair(serverID, clientID, now)
	server.ServerSignatureAlgorithms = []SignatureScheme{0x0918}
	server.ClientSignatureAlgorithms = []SignatureScheme{MLDSA65}
	server.ClientCertificateSignatureAlgorithms = []SignatureScheme{0x0912}
	a, b := pqHandshakePair(t, server, client)
	checkPQPeer(t, a, clientID, MLDSA65, ca.root)
	checkPQPeer(t, b, serverID, 0x0918, ca.root)
	if a.state.LocalCertificateMessageBytes <= maxPlaintext || b.state.LocalCertificateMessageBytes <= maxPlaintext ||
		a.full < 2 || b.full < 1 {
		t.Fatal("large SLH-signed Certificate messages did not span records")
	}

	t.Run("wrong client handshake scheme", func(t *testing.T) {
		restricted := server.Clone()
		restricted.ClientSignatureAlgorithms = []SignatureScheme{MLDSA44}
		denied, remote := pqHandshakePair(t, restricted, client)
		if denied.err == nil || !strings.Contains(denied.err.Error(), "didn't provide a certificate") || remote.err == nil {
			t.Fatalf("incompatible client key was not refused: %v, %v", denied.err, remote.err)
		}
	})
	t.Run("wrong client certificate scheme", func(t *testing.T) {
		restricted := server.Clone()
		restricted.ClientCertificateSignatureAlgorithms = []SignatureScheme{MLDSA65}
		denied, remote := pqHandshakePair(t, restricted, client)
		if denied.err == nil || !strings.Contains(denied.err.Error(), "no client chain satisfies") || remote.err == nil {
			t.Fatalf("incompatible client chain was not refused: %v, %v", denied.err, remote.err)
		}
	})
	t.Run("untrusted client", func(t *testing.T) {
		restricted := server.Clone()
		restricted.ClientPathAnchors = nil
		denied, remote := pqHandshakePair(t, restricted, client)
		if !errors.Is(denied.err, composite.ErrSLHPath) || remote.err == nil {
			t.Fatalf("client authenticated without an explicit anchor: %v, %v", denied.err, remote.err)
		}
	})
}
