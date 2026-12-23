// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestStandaloneListenerReadiness(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := &jose.JSONWebKey{Key: publicKey}
	makeMode := func(addr string) *standaloneMode {
		t.Helper()
		token := make([]byte, 32)
		if _, err := rand.Read(token); err != nil {
			t.Fatal(err)
		}
		return newStandaloneMode("127.0.0.1", addr, base64.RawURLEncoding.EncodeToString(token), jwk)
	}
	start := func(sm *standaloneMode) {
		t.Helper()
		if err := sm.Run(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := sm.Cleanup(); err != nil {
				t.Error(err)
			}
		})
	}

	first := makeMode("127.0.0.1:0")
	start(first)
	occupied := makeMode(first.srv.Addr)
	if err := occupied.Run(); err == nil {
		t.Fatal("reported readiness on a busy port")
	}
	if err := occupied.Cleanup(); err != nil {
		t.Fatal(err)
	}
	second := makeMode("127.0.0.1:0")
	start(second)
	client := &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	for _, sm := range []*standaloneMode{first, second} {
		for _, src := range []*standaloneMode{first, second} {
			resp, err := client.Get("http://" + sm.srv.Addr + "/.well-known/acme-challenge/" + src.token)
			if err != nil {
				t.Fatal("local HTTP listener unavailable")
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
			if resp.Body.Close() != nil || err != nil {
				t.Fatal("cannot read HTTP challenge")
			}
			if sm != src {
				if resp.StatusCode != http.StatusNotFound {
					t.Fatal("listener exposed another challenge")
				}
				continue
			}
			expected, err := acme.KeyAuthorization(sm.token, jwk)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != expected {
				t.Fatal("incorrect challenge response")
			}
		}
	}
	if err := first.Cleanup(); err != nil {
		t.Fatal(err)
	}
	start(occupied)
}
