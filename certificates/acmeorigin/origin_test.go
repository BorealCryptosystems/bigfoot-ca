// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeorigin

import "testing"

func TestParseACMEPublicOrigin(t *testing.T) {
	for _, raw := range []string{
		"https://ca.example.test",
		"https://ca.example.test:1",
		"https://ca.example.test:65535",
		"https://127.0.0.1:8443",
		"https://[::1]:9443",
		"https://xn--bcher-kva.example",
		"https://localhost",
	} {
		t.Run(raw, func(t *testing.T) {
			parsed, err := Parse(raw)
			if err != nil || parsed.String() != raw {
				t.Fatalf("valid origin changed or rejected: %v", err)
			}
		})
	}
	for _, raw := range []string{
		"",
		"http://ca.example.test",
		"https://:443",
		"https://ca.example.test:",
		"https://[::1]:",
		"https://ca.example.test:0",
		"https://ca.example.test:65536",
		"https://ca.example.test:443",
		"https://ca.example.test:00443",
		"https://ca.example.test:08443",
		"https://CA.example.test",
		"https://ca.example.test.",
		"https://[0:0:0:0:0:0:0:1]:9443",
		"https://[::ffff:127.0.0.1]",
		"https://[ca.example.test]",
		"https://[127.0.0.1]:8443",
		"https://0x7f.0.0.1",
		"https://0x7f000001",
		"https://ca.example.123",
		"https://ca.example.0xabc",
		"https://ca.example.0x",
		"https://ca.example.test/",
		"https://ca.example.test?",
		"https://ca.example.test#",
		"https://user@ca.example.test",
		"https://ca%2Fother.example",
		"https://ca%20other.example",
		"https://%C3%BC.example",
		"https://bücher.example",
		"https://ca..example",
		"https://-ca.example",
		"https://xn--a.example",
		"https://127.0.0.999",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatal("malformed or rewritten origin was accepted")
			}
		})
	}
}
