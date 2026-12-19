// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCanonicalACMEHostGuard(t *testing.T) {
	called := 0
	handler := requireCanonicalACMEHost("https://CA.Example.test:443", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		host string
		want int
	}{
		{"ca.example.test", http.StatusNoContent},
		{"CA.EXAMPLE.TEST.:443", http.StatusNoContent},
		{"ca.example.test:00443", http.StatusNoContent},
		{"api.example.test", http.StatusMisdirectedRequest},
		{"ca.example.test:8443", http.StatusMisdirectedRequest},
		{"ca.example.test@evil.test", http.StatusMisdirectedRequest},
		{"ca.example.test:", http.StatusMisdirectedRequest},
		{"ca.example.test#", http.StatusMisdirectedRequest},
		{"ca.example.test?", http.StatusMisdirectedRequest},
		{"ca%2Eexample.test", http.StatusMisdirectedRequest},
		{"ca.example.test%3A443", http.StatusMisdirectedRequest},
		{"ca.example.test\n", http.StatusMisdirectedRequest},
		{strings.Repeat("a", 301), http.StatusMisdirectedRequest},
		{"", http.StatusMisdirectedRequest},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://ca.example.test/acme/prov/directory", nil)
		req.Host = test.host
		res := httptest.NewRecorder()
		before := called
		handler.ServeHTTP(res, req)
		if res.Code != test.want {
			t.Errorf("Host %q: status %d, want %d", test.host, res.Code, test.want)
		}
		if test.want != http.StatusNoContent && called != before {
			t.Errorf("Host %q reached ACME handler", test.host)
		}
	}
}

func TestNormalizedACMEHostRejectsAmbiguousAuthority(t *testing.T) {
	for _, host := range []string{
		"ca.example.test:",
		"ca.example.test#",
		"ca.example.test?",
		"ca%2Eexample.test",
		"ca.example.test%3A443",
		"ca.example.test\n",
		"bücher.example.test",
		strings.Repeat("a", 301),
	} {
		if normalized, ok := normalizedACMEHost(host); ok {
			t.Errorf("ambiguous Host %q accepted as %q", host, normalized)
		}
	}
	if got, ok := normalizedACMEHost("CA.EXAMPLE.TEST.:00443"); !ok ||
		got != "ca.example.test:443" {
		t.Fatalf("documented Host equivalence lost: %q, %t", got, ok)
	}
	if got, ok := normalizedACMEHost("[::1]:9443"); !ok ||
		got != "[::1]:9443" {
		t.Fatalf("canonical IPv6 Host rejected: %q, %t", got, ok)
	}
}
