// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"slices"
	"testing"
	"time"
)

func checkPQServerVersions(t *testing.T, mode string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := newPQTestCA(t, key, time.Now())
	id := root.identity(t, key, 2)
	cfg := &Config{
		MinVersion:       VersionTLS12,
		MaxVersion:       VersionTLS12,
		CipherSuites:     []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []CurveID{X25519},
	}
	if err := cfg.ValidateServerPolicy(&id); (err == nil) != (mode == "default") {
		t.Fatalf("unexpected TLS 1.2 result in %s: %v", mode, err)
	}
	cfg.CurvePreferences = []CurveID{CurveP384}
	if err := cfg.ValidateServerPolicy(&id); (err != nil) != (mode == "kex pq") {
		t.Fatalf("unexpected P-384 result in %s: %v", mode, err)
	}
	cfg.CipherSuites = []uint16{TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	if cfg.ValidateServerPolicy(&id) == nil {
		t.Fatal("RSA authentication selected with ECDSA key")
	}
}

func TestPQDefaultSignatureSchemes(t *testing.T) {
	if authPolicy != "all" || isDisabledSignatureAlgorithm(VersionTLS13, 0x0911, false) {
		t.Skip("requires default runtime authentication policy")
	}
	names := []string{
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s",
		"SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
		"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
		"SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
	}
	cv, cert := (&Config{}).clientSchemes()
	for i, name := range names {
		want := SignatureScheme(0x0904 + i)
		if i >= 3 {
			want = SignatureScheme(0x0911 + i - 3)
		}
		got, ok := SignatureSchemeByName(name)
		if !ok || got != want {
			t.Fatalf("wire code for %s = %04x", name, uint16(got))
		}
		for _, list := range [][]SignatureScheme{cv, cert} {
			if pos := slices.Index(list, got); pos < 0 || slices.Contains(list[pos+1:], got) {
				t.Fatalf("%s missing or duplicated", name)
			}
		}
		if !isDisabledSignatureAlgorithm(VersionTLS12, got, false) || !isDisabledSignatureAlgorithm(VersionTLS12, got, true) {
			t.Fatalf("%s enabled for TLS 1.2", name)
		}
	}
	for _, name := range []string{"HashSLH-DSA-SHAKE-256f", "MLDSA87", "0x0911", ""} {
		if _, ok := SignatureSchemeByName(name); ok {
			t.Fatalf("unexpected signature scheme %q", name)
		}
	}
}

func TestPQSessionPolicy(t *testing.T) {
	now := time.Now()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ca := newPQTestCA(t, key, now)
	leaf, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	id := ca.identity(t, leaf, 2)
	server, client := ca.pair(id, id, now)
	server.SessionTicketsDisabled = false
	server.ServerSignatureAlgorithms = []SignatureScheme{MLDSA44}
	server.ClientSignatureAlgorithms = []SignatureScheme{MLDSA44}
	server.ClientCertificateSignatureAlgorithms = []SignatureScheme{MLDSA65}
	client.ClientSessionCache = NewLRUClientSessionCache(1)
	if err := server.ValidateServerPolicy(&id); err != nil {
		t.Fatal(err)
	}
	for _, resumed := range []bool{false, true} {
		a, b := pqHandshakePair(t, server, client)
		if a.err != nil || b.err != nil || a.state.DidResume != resumed || b.state.DidResume != resumed {
			t.Fatalf("wanted resume=%t, got %t/%t, errors %v/%v", resumed, a.state.DidResume, b.state.DidResume, a.err, b.err)
		}
	}
	changed := server.Clone()
	changed.ClientCertificateSignatureAlgorithms = []SignatureScheme{MLDSA44}
	a, b := pqHandshakePair(t, changed, client)
	if a.err == nil || b.err == nil || a.state.DidResume || b.state.DidResume {
		t.Fatal("ticket bypassed the new issuer policy")
	}
	legacy := &Config{MinVersion: VersionTLS12, MaxVersion: VersionTLS12}
	if legacy.ValidateServerPolicy(&id) == nil {
		t.Fatal("accepted ML-DSA key for TLS 1.2 only")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.CipherSuitesTLS13 = []uint16{} },
		func(c *Config) { c.ServerSignatureAlgorithms = []SignatureScheme{} },
		func(c *Config) { c.ClientSignatureAlgorithms = []SignatureScheme{} },
		func(c *Config) { c.ClientCertificateSignatureAlgorithms = []SignatureScheme{} },
		func(c *Config) { c.ServerSignatureAlgorithms = []SignatureScheme{MLDSA65} },
	} {
		bad := server.Clone()
		change(bad)
		if bad.ValidateServerPolicy(&id) == nil {
			t.Fatal("accepted incompatible server policy")
		}
	}
}
