// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
)

func TestListenerTLSLegacyMinimumReload(t *testing.T) {
	const path = "testdata/ca.json"
	cfg, err := config.LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLS.MinVersion = 1.3
	instance, err := New(cfg, WithConfigFile(path), WithQuiet(true))
	if err != nil {
		t.Fatal(err)
	}
	var addresses []string
	done := make(chan error, 2)
	t.Cleanup(func() {
		if err := instance.Stop(); err != nil {
			t.Error(err)
		}
		for range addresses {
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Error(err)
			}
		}
	})
	for _, endpoint := range []*server.Server{instance.srv, instance.acmeSrv} {
		if endpoint.WriteTimeout != 300*time.Second || endpoint.ReadHeaderTimeout != 15*time.Second ||
			endpoint.ReadTimeout != 15*time.Second || endpoint.IdleTimeout != 15*time.Second {
			t.Fatal("listener signing and input deadlines were not kept separate")
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { done <- endpoint.Serve(ln) }()
		select {
		case <-endpoint.ServeReady():
			addresses = append(addresses, ln.Addr().String())
		case err := <-done:
			t.Fatalf("startup failed: %v", err)
		}
	}
	roots := x509.NewCertPool()
	for _, root := range instance.auth.GetRootCertificates() {
		roots.AddCert(root)
	}
	check := func() {
		t.Helper()
		for _, address := range addresses {
			for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
				conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 300 * time.Second}, "tcp4", address, &tls.Config{
					MinVersion: version,
					MaxVersion: version,
					RootCAs:    roots,
				})
				if err == nil {
					conn.Close()
				}
				if (err == nil) != (version == tls.VersionTLS13) {
					t.Fatalf("unexpected result on %s with TLS %x: %v", address, version, err)
				}
			}
		}
	}
	check()
	if err := instance.Reload(); err == nil || !strings.Contains(err.Error(), "TLS policy requires restart") {
		t.Fatalf("accepted weaker legacy TLS version: %v", err)
	}
	check()
}

func TestListenerTLSRenewalPolicy(t *testing.T) {
	now := time.Now()
	public, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "service root"},
		SerialNumber:          big.NewInt(1),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
	}
	encode := func(leaf *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, leaf, template, pub, issuer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	root := encode(template, public)
	names := []string{"service.example.invalid"}
	issue := func(serial int64, key crypto.Signer) *tls.Certificate {
		t.Helper()
		leaf := encode(&x509.Certificate{
			SerialNumber: big.NewInt(serial),
			DNSNames:     names,
			NotBefore:    template.NotBefore,
			NotAfter:     template.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, key.Public())
		cert := &tls.Certificate{
			Certificate: [][]byte{leaf.Raw},
			PrivateKey:  key,
			Leaf:        leaf,
		}
		if err := authority.VerifyServiceTLSIdentity(cert, root, names); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	makeKey := func() crypto.Signer {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	old := issue(2, makeKey())
	newID := issue(3, makeKey())
	_, excluded, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	incompatible := issue(4, excluded)
	security := snapshotListenerSecurity(&config.TLSOptions{MinVersion: 1.3}, config.ListenerTLS{
		ServerSignatureAlgorithms: []uint16{uint16(tls.MLDSA65)},
	})
	next := newID
	renew := security.checkedRenewal(func() (*tls.Certificate, error) { return next, nil }, false)
	renewer, err := NewTLSRenewer(old, renew)
	if err != nil {
		t.Fatal(err)
	}
	renewer.Run()
	defer renewer.Stop()
	renewer.renewCertificate()
	if renewer.getCertificate() != newID {
		t.Fatal("valid rotation failed")
	}
	next = incompatible
	renewer.renewCertificate()
	if renewer.getCertificate() != newID {
		t.Fatal("incompatible rotation replaced the valid identity")
	}
}
