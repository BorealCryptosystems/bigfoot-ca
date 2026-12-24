// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestListenerCapabilities(t *testing.T) {
	groups := map[string]string{
		"X25519": "tls.group", "CurveP256": "tls.group",
		"CurveP384": "tls.group", "CurveP521": "tls.group",
		"MLKEM1024":          "tls.group",
		"X25519MLKEM768":     "tls.hybrid",
		"SecP256r1MLKEM768":  "tls.hybrid",
		"SecP384r1MLKEM1024": "tls.hybrid",
	}
	suites := map[string]bool{
		"TLS_AES_128_GCM_SHA256":       true,
		"TLS_AES_256_GCM_SHA384":       true,
		"TLS_CHACHA20_POLY1305_SHA256": true,
	}
	handshakes, certificates := 0, 0
	for _, f := range capability.Current().Features {
		switch f.Name {
		case "tls.group", "tls.hybrid":
			if _, ok := listenerGroup(f.Algorithm); !ok || groups[f.Algorithm] != f.Name || f.Role != "key_exchange" {
				t.Errorf("bad group %+v", f)
			}
			delete(groups, f.Algorithm)
		case "tls.cipherSuite13":
			if _, ok := tls13Suite(f.Algorithm); !ok || !suites[f.Algorithm] || f.Role != "cipher_suite" {
				t.Errorf("bad suite %+v", f)
			}
			delete(suites, f.Algorithm)
		case "tls.handshakeSignature":
			if _, ok := handshakeScheme(f.Algorithm); !ok || f.Role != "certificate_verify" {
				t.Errorf("unsupported handshake signature %+v", f)
			}
			handshakes++
		case "tls.certificateSignature":
			if _, ok := certificateScheme(f.Algorithm); !ok || f.Role != "client_chain" {
				t.Errorf("unsupported certificate signature %+v", f)
			}
			certificates++
		default:
			continue
		}
		if !f.Recognized || f.Build != "compiled" || f.Availability != "conditional" || f.Activation != "unknown" || f.Qualification != capability.NotVerified {
			t.Errorf("TLS feature misreported: %+v", f)
		}
	}
	// 7 conventional schemes, 3 ML-DSA and 12 Pure SLH-DSA.
	// Three RSA PKCS#1 schemes are restricted to certificates.
	if handshakes != 22 || certificates != 25 {
		t.Fatalf("got %d handshake and %d certificate schemes", handshakes, certificates)
	}
	if len(groups)+len(suites) != 0 {
		t.Fatalf("missing groups %v, suites %v", groups, suites)
	}
}
