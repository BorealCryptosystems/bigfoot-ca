// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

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
	makeServer := func(code int) *Server {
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
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverID, nil },
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      pool,
		})
		s.RequireTLS = true
		policy := config.ListenerTLS{
			CipherSuitesTLS13:                    []uint16{tls.TLS_AES_256_GCM_SHA384},
			SupportedGroups:                      []tls.CurveID{tls.SecP384r1MLKEM1024},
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
	srv := makeServer(http.StatusNoContent)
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
	check := func(major, status int, present bool) {
		t.Helper()
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			RootCAs:          pool,
			ServerName:       "test.example.invalid",
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		}
		if present {
			cfg.Certificates = []tls.Certificate{clientID}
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
		if !present || resp.StatusCode != status || resp.ProtoMajor != major {
			t.Fatalf("unexpected response %v %v", resp.Proto, resp.StatusCode)
		}
	}
	check(1, http.StatusNoContent, true)
	check(2, http.StatusNoContent, true)
	check(1, 0, false)
	if err := srv.Reload(makeServer(http.StatusAccepted)); err != nil {
		t.Fatal(err)
	}
	check(2, http.StatusAccepted, true)
	check(1, 0, false)
}
