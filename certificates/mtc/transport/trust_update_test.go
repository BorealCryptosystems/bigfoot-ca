// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestPrivateTrustUpdateOverMutualTLS(t *testing.T) {
	dir := t.TempDir()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	trust := certificate.Trust{
		Mode:         certificate.TrustDirectKey,
		CAID:         []byte{0x81, 0xfd, 0x59, 1},
		MirrorID:     []byte{0x81, 0xfd, 0x59, 2},
		LogNumber:    1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey),
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey),
		Now:          time.Now().UTC(), Purpose: x509.ExtKeyUsageServerAuth,
		DNSName:    "initial.example.test",
		Revocation: certificate.RevocationByPolicyNotRequired,
		Limits:     certificate.DefaultLimits(),
	}
	identity, err := certificate.TrustStateIdentity(trust)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	trust.DNSName = "next.example.test"
	next, err := EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	source, err := truststate.Open(filepath.Join(dir, "source-config.db"),
		filepath.Join(dir, "source-anchor.db"), identity, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	destination, err := truststate.Open(filepath.Join(dir, "client-config.db"),
		filepath.Join(dir, "client-anchor.db"), identity, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	for _, store := range []*truststate.Store{source, destination} {
		if err := store.Bootstrap(1, sha256.Sum256(initial), initial,
			ValidateTrustPolicyForIdentity(identity, 64<<10)); err != nil {
			t.Fatal(err)
		}
	}
	pool, serverCert, allowed, denied := testTLS(t)
	handler, err := NewPrivateTrustUpdateHandler(source,
		sha256.Sum256(allowed.Certificate[0]), Limits{
			MaxBodyBytes: 16 << 10, MaxConcurrent: 2,
		})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	server.StartTLS()
	defer server.Close()
	newRPC := func(cert tls.Certificate, maxResponse int64) *Client {
		rpc, err := NewClient(server.URL, &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert},
		}, ClientOptions{
			Timeout: 5 * time.Second, MaxRequestBytes: 16 << 10,
			MaxResponseBytes: maxResponse,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rpc
	}
	wrong := TrustUpdateClient{
		RPC: newRPC(denied, 16<<10), Store: destination,
		Identity: identity,
	}
	if err := wrong.Fetch(context.Background()); !errors.Is(err, ErrRemote) {
		t.Fatalf("unauthorized reader accepted: %v", err)
	}
	if err := source.ApplyAuthenticated(2, next,
		ValidateTrustPolicyForIdentity(identity, 64<<10)); err != nil {
		t.Fatal(err)
	}
	client := TrustUpdateClient{
		RPC: newRPC(allowed, 16<<10), Store: destination,
		Identity: identity,
	}
	if err := client.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := destination.Snapshot()
	if err != nil || got.Version != 2 || !bytes.Equal(got.Payload, next) {
		t.Fatalf("authenticated update: %+v, %v", got, err)
	}
	if err := client.Fetch(context.Background()); err != nil {
		t.Fatalf("idempotent fetch: %v", err)
	}
	client.RPC = newRPC(allowed, 8)
	if err := client.Fetch(context.Background()); !errors.Is(err, ErrRemote) {
		t.Fatalf("oversized response accepted: %v", err)
	}
	response, err := (&http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{allowed},
		}},
	}).Get(server.URL + "/internal/mtc/trust/state?unexpected=1")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unexpected query accepted: %d", response.StatusCode)
	}
}
