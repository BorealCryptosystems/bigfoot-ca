// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestListenerSignatureDeadline(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	past := time.Now().Add(-time.Second)
	if err := conn.SetDeadline(past); err != nil {
		t.Fatal(err)
	}
	if err := setSignatureDeadline(t.Context(), conn, 300*time.Second); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte{1})
		result <- err
	}()
	var data [1]byte
	if _, err := conn.Read(data[:]); err != nil || data[0] != 1 {
		t.Fatalf("signature phase retained the ClientHello deadline: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithDeadline(t.Context(), past)
	defer cancel()
	if err := setSignatureDeadline(expired, conn, 300*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("parent deadline not respected: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := setSignatureDeadline(t.Context(), conn, 300*time.Second); err == nil {
		t.Fatal("closed connection accepted for signing")
	}
}

func TestListenerTLSHTTPAndReload(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "listener root"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	identity := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		kpub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			DNSNames:     []string{"test.example.invalid"},
			NotBefore:    root.NotBefore,
			NotAfter:     root.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		cert, err := x509.CreateCertificate(rand.Reader, template, root, kpub, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: priv}
	}
	serverID := identity(2, x509.ExtKeyUsageServerAuth)
	clientID := identity(3, x509.ExtKeyUsageClientAuth)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	makeServer := func(code int, identity tls.Certificate, groups ...tls.CurveID) *Server {
		t.Helper()
		s := New(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state := r.TLS
			if state == nil || !state.HandshakeComplete || len(state.VerifiedChains) != 1 ||
				len(state.PeerCertificates) != 1 || !state.PeerCertificates[0].Equal(state.VerifiedChains[0][0]) ||
				state.PeerCertificates[0].SerialNumber.Int64() != 3 || state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 ||
				state.CurveID != tls.SecP384r1MLKEM1024 {
				http.Error(w, "unverified request", http.StatusForbidden)
				return
			}
			w.WriteHeader(code)
		}), &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &identity, nil },
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      pool,
		})
		s.RequireTLS = true
		policy := config.ListenerTLS{
			CipherSuitesTLS13:                    []uint16{tls.TLS_AES_256_GCM_SHA384},
			SupportedGroups:                      groups,
			ServerSignatureAlgorithms:            []uint16{uint16(tls.Ed25519)},
			ClientSignatureAlgorithms:            []uint16{uint16(tls.Ed25519)},
			ClientCertificateSignatureAlgorithms: []uint16{uint16(tls.Ed25519)},
			ClientAuth:                           tls.RequireAndVerifyClientCert,
		}
		if err := s.ConfigureListenerTLS(policy, []*x509.Certificate{root}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	srv := makeServer(http.StatusNoContent, serverID, tls.SecP384r1MLKEM1024, tls.X25519MLKEM768)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-srv.ServeReady():
	case err := <-done:
		t.Fatalf("failed to start: %v", err)
	}
	defer func() {
		if err := srv.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	cache := tls.NewLRUClientSessionCache(2)
	check := func(major, status int, present, resumed bool, serial int64) {
		t.Helper()
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			RootCAs:          pool,
			ServerName:       "test.example.invalid",
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		}
		if present {
			cfg.Certificates = []tls.Certificate{clientID}
			cfg.ClientSessionCache = cache
		}
		transport := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: major == 2}
		defer transport.CloseIdleConnections()
		client := http.Client{Transport: transport, Timeout: srv.ReadTimeout}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			if !present {
				return
			}
			t.Fatal(err)
		}
		defer resp.Body.Close()
		state := resp.TLS
		if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
			state.DidResume != resumed || state.CurveID != tls.SecP384r1MLKEM1024 ||
			state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 || len(state.VerifiedChains) != 1 ||
			len(state.PeerCertificates) != 1 || state.PeerCertificates[0].SerialNumber.Int64() != serial ||
			!state.PeerCertificates[0].Equal(state.VerifiedChains[0][0]) {
			t.Fatal("client observed unexpected TLS acceptance, session or service identity")
		}
		t.Logf("version=%x group=%s suite=%s resumed=%t serverCertificateSignature=%s",
			state.Version, state.CurveID, tls.CipherSuiteName(state.CipherSuite), state.DidResume, state.PeerCertificates[0].SignatureAlgorithm)
		if !present || resp.StatusCode != status || resp.ProtoMajor != major {
			t.Fatalf("unexpected response %v %v", resp.Proto, resp.StatusCode)
		}
	}
	check(1, http.StatusNoContent, true, false, 2)
	check(2, http.StatusNoContent, true, true, 2)
	check(1, 0, false, false, 0)
	// Keep the same client cache and trust root. A more restrictive policy
	// and a renewed service credential must invalidate old resumption keys.
	renewed := identity(4, x509.ExtKeyUsageServerAuth)
	if err := srv.Reload(makeServer(http.StatusAccepted, renewed, tls.SecP384r1MLKEM1024)); err != nil {
		t.Fatal(err)
	}
	check(2, http.StatusAccepted, true, false, 4)
	check(1, http.StatusAccepted, true, true, 4)
	check(1, 0, false, false, 0)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: srv.ReadTimeout}, "tcp4", addr, &tls.Config{
		RootCAs:          pool,
		ServerName:       "test.example.invalid",
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{clientID},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err == nil {
		conn.Close()
		t.Fatal("disallowed group negotiated after reload")
	}
	if !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("expected TLS alert when no group is shared: %v", err)
	}
}
