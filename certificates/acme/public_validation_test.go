// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"net/netip"
	"net/url"
	"testing"
)

func TestPublicDNSValidation(t *testing.T) {
	for _, s := range []string{"localhost", "test.local", "a.home.arpa", "com", "co.uk", "127.0.0.1", "abc..com", "-a.org", "*.example.com", "a.example.com."} {
		if PublicDNSName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"one.example.com", "example.co.uk", "a.example.net"} {
		if !PublicDNSName(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "::1", "::ffff:10.0.0.1", "192.168.10.1", "100.64.0.2", "169.254.1.1", "fd00::1", "2001:db8::3", "64:ff9b::1", "192.0.2.1"} {
		if publicAddress(netip.MustParseAddr(s)) {
			t.Errorf("accepted nonpublic %q", s)
		}
	}
	if !publicAddress(netip.MustParseAddr("148.113.152.75")) {
		t.Fatal("rejected public address")
	}
	for _, s := range []string{"http://localhost/", "https://name@example.com/", "http://example.com:8080/", "file:///a", "https://192.0.2.2/"} {
		u, err := url.Parse(s)
		if err != nil || allowedChallengeURL(u) {
			t.Errorf("invalid destination %q", s)
		}
	}
	u, err := url.Parse("https://example.com/validation")
	if err != nil || !allowedChallengeURL(u) {
		t.Fatal("public HTTPS destination rejected")
	}
}
