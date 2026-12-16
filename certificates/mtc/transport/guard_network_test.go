// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func testTLS(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate,
		&rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	issue := func(serial int64, server bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test peer"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if server {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, root,
			&key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key, Leaf: parsed}
	}
	return pool, issue(2, true), issue(3, false), issue(4, false)
}

// This is an integration test: it uses a real TLS listener and bbolt guard.
func TestGuardRPCMutualTLSAndLimits(t *testing.T) {
	pool, serverCert, caClient, otherClient := testTLS(t)
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	store, err := guard.Open(filepath.Join(t.TempDir(), "guard.db"), origin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(caClient.Certificate[0]),
		Mirror: sha256.Sum256(otherClient.Certificate[0]),
	}
	if _, err := NewGuardHandler(store, RoleFingerprints{
		Guard: roles.Guard, Mirror: roles.Guard,
	}, Limits{MaxBodyBytes: 4096, MaxConcurrent: 2}); err == nil {
		t.Fatal("one certificate accepted for both roles")
	}
	handler, err := NewGuardHandler(store, roles,
		Limits{MaxBodyBytes: 4096, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	server.StartTLS()
	defer server.Close()
	opts := ClientOptions{Timeout: 5 * time.Second,
		MaxRequestBytes: 4096, MaxResponseBytes: 4096}
	makeClient := func(cert tls.Certificate) GuardClient {
		rpc, err := NewClient(server.URL, &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert},
		}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return GuardClient{RPC: rpc}
	}
	good := makeClient(caClient)
	other := makeClient(otherClient)
	root := merkle.LeafHash([]byte("entry"))
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 1, Root: root},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Reserve(context.Background(), id, candidate, nil); err == nil {
		t.Fatal("wrong mTLS principal reserved a checkpoint")
	}
	if _, err := good.Reserve(context.Background(), id, candidate, nil); err != nil {
		t.Fatal(err)
	}
	if found, ok, err := good.Lookup(context.Background(), id); err != nil || !ok ||
		found.Candidate != candidate {
		t.Fatalf("lookup: %v, %v, %v", found, ok, err)
	}
	if err := good.Confirm(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if latest, ok, err := good.Latest(context.Background()); err != nil || !ok || !latest.Confirmed {
		t.Fatalf("latest: %v, %v, %v", latest, ok, err)
	}
	if _, err := NewClient("http://127.0.0.1", &tls.Config{
		Certificates: []tls.Certificate{caClient},
	}, opts); err == nil {
		t.Fatal("cleartext guard URL accepted")
	}
	if _, err := NewClient(server.URL, &tls.Config{
		InsecureSkipVerify: true, Certificates: []tls.Certificate{caClient},
	}, opts); err == nil {
		t.Fatal("unverified server accepted")
	}
	if _, err := NewClient(server.URL, &tls.Config{
		Certificates: []tls.Certificate{caClient},
	}, opts); err == nil {
		t.Fatal("implicit system trust roots accepted")
	}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/internal/mtc/guard/latest", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{otherClient},
	}}}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong role status: %d", response.StatusCode)
	}
}
