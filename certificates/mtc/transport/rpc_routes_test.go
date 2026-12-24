// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// Every RPC must reject the other principal before reading the payload.
// An authorized request on a different protocol version must remain unrouted.
func TestMTCInternalRPCBoundaries(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			checkRPCBoundaries(t, version)
		})
	}
}

func checkRPCBoundaries(t *testing.T, version string) {
	t.Helper()
	dir := t.TempDir()
	const origin = "oid/1.3.6.1.4.1.32473.1.0.1"
	const caName = "oid/1.3.6.1.4.1.32473.1"
	roots, serverCert, guardCert, mirrorCert := testTLS(t)
	roles := RoleFingerprints{
		Guard:  sha256.Sum256(guardCert.Certificate[0]),
		Mirror: sha256.Sum256(mirrorCert.Certificate[0]),
	}
	store, err := guard.Open(filepath.Join(dir, "guard.db"), origin, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	signer := func(name string) *cosign.Signer {
		t.Helper()
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		s, err := cosign.NewSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	caSigner, mirrorSigner := signer(caName), signer("oid/1.3.6.1.4.1.32473.2")
	replica, err := mirror.Open(filepath.Join(dir, "log.db"), filepath.Join(dir, "mirror.db"),
		origin, caName, caSigner.Public(), mirrorSigner, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := replica.Close(); err != nil {
			t.Error(err)
		}
	})
	limits := Limits{MaxBodyBytes: 8192, MaxConcurrent: 2}
	var g, m http.Handler
	prefix, other := "/internal/mtc/", "/internal/mtc/v2/"
	guardPaths := []string{"GET latest", "POST lookup", "POST reserve", "POST confirm"}
	mirrorPaths := []string{"GET state", "GET latest", "POST apply", "POST subtree"}
	if version == "v2" {
		prefix, other = other, prefix
		guardPaths = append(guardPaths, "POST effect")
		mirrorPaths = append(mirrorPaths, "POST verify-checkpoint", "POST effect",
			"POST public/refresh", "GET public/current", "POST public/promote", "POST public/restore")
		public, err := NewPublicMirrorDistribution(replica, 64<<10, 2, time.Hour, "")
		if err != nil {
			t.Fatal(err)
		}
		g, err = NewFencedGuardHandler(store, roles, limits)
		if err != nil {
			t.Fatal(err)
		}
		m, err = NewFencedMirrorHandler(replica, roles, limits, public)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		g, err = NewGuardHandler(store, roles, limits)
		if err != nil {
			t.Fatal(err)
		}
		mirrorPaths = append(mirrorPaths, "POST public/refresh")
		m, err = NewMirrorHandler(replica, roles, limits)
		if err != nil {
			t.Fatal(err)
		}
	}
	client := func(identity tls.Certificate) *http.Client {
		c := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{identity},
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	guardReader, mirrorReader := client(guardCert), client(mirrorCert)
	for _, role := range []struct {
		name            string
		handler         http.Handler
		paths           []string
		allowed, denied *http.Client
	}{
		{"guard", g, guardPaths, guardReader, mirrorReader},
		{"mirror", m, mirrorPaths, mirrorReader, guardReader},
	} {
		srv := httptest.NewUnstartedServer(role.handler)
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		for _, spec := range role.paths {
			method, name, _ := strings.Cut(spec, " ")
			suffix := role.name + "/" + name
			t.Run(suffix, func(t *testing.T) {
				probe := func(c *http.Client, verb, path string, want int) {
					t.Helper()
					var body io.Reader
					if verb == http.MethodPost {
						body = strings.NewReader("{}")
					}
					req, err := http.NewRequestWithContext(t.Context(), verb, srv.URL+path, body)
					if err != nil {
						t.Fatal(err)
					}
					if body != nil {
						req.Header.Set("Content-Type", "application/json")
					}
					resp, err := c.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					if err := resp.Body.Close(); err != nil {
						t.Fatal(err)
					}
					if resp.StatusCode != want {
						t.Fatalf("%s %s returned %d, want %d", verb, path, resp.StatusCode, want)
					}
				}
				probe(role.denied, method, prefix+suffix, http.StatusForbidden)
				probe(role.allowed, http.MethodDelete, prefix+suffix, http.StatusMethodNotAllowed)
				probe(role.allowed, method, other+suffix, http.StatusNotFound)
				if method == http.MethodPost {
					probe(role.allowed, method, prefix+suffix, http.StatusBadRequest)
				}
			})
		}
	}
}
