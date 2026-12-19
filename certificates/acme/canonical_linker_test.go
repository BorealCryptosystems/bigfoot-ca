// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCanonicalLinkerIgnoresRequestHost(t *testing.T) {
	linker, err := NewCanonicalLinker("https://ca.example.test:9443", "acme")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "https://api.example.test/acme/prov/directory", nil)
	request.Host = "api.example.test:9000"
	ctx := newBaseURLContext(context.Background(), request)
	got := linker.GetLink(ctx, DirectoryLinkType)
	if !strings.HasPrefix(got, "https://ca.example.test:9443/") ||
		strings.Contains(got, "api.example.test") {
		t.Fatalf("ACME link used untrusted Host: %q", got)
	}
	legacy := NewLinker("ca.example.test:9443", "acme")
	if got := legacy.GetLink(ctx, DirectoryLinkType); !strings.HasPrefix(got, "https://api.example.test:9000/") {
		t.Fatalf("legacy linker changed unexpectedly: %q", got)
	}
	if _, err := NewCanonicalLinker("http://ca.example.test", "acme"); err == nil {
		t.Fatal("non-HTTPS canonical origin accepted")
	}
	for _, origin := range []string{
		"https://:443",
		"https://ca.example.test:",
		"https://ca%2Fother.example",
		"https://ca%20other.example",
		"https://%C3%BC.example",
		"https://bücher.example",
		"https://ca.example.test#",
		"https://CA.example.test",
		"https://ca.example.test.",
		"https://ca.example.test:443",
		"https://ca.example.test:00443",
		"https://0x7f000001",
		"https://ca.example.123",
		"https://[0:0:0:0:0:0:0:1]",
	} {
		if _, err := NewCanonicalLinker(origin, "acme"); err == nil {
			t.Errorf("malformed canonical origin %q accepted", origin)
		}
	}
	for _, origin := range []string{
		"https://ca.example.test",
		"https://127.0.0.1:8443",
		"https://[::1]:9443",
	} {
		canonical, err := NewCanonicalLinker(origin, "acme")
		if err != nil || !strings.HasPrefix(canonical.GetLink(ctx, DirectoryLinkType), origin+"/") {
			t.Errorf("valid canonical origin %q changed: %v", origin, err)
		}
	}
}
