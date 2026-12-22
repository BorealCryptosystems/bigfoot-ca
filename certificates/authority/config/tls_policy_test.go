// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/tls"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestResolveListenerTLSDefaults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config Config
		want   tls.ClientAuthType
	}{
		{"implicit", Config{}, tls.VerifyClientCertIfGiven},
		{"empty", Config{TLS: &TLSOptions{}}, tls.VerifyClientCertIfGiven},
		{"legacy strict", Config{RequireClientCertificate: true}, tls.RequireAndVerifyClientCert},
		{"legacy PQ", Config{RequireClientCertificate: true, PQClientTLSProfile: true}, tls.RequireAndVerifyClientCert},
		{"composite", Config{AuthorityConfig: &AuthConfig{X509Profile: "id-MLDSA44-Ed25519-SHA512"}}, tls.NoClientCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.config.ResolveListenerTLS()
			if err != nil || !reflect.DeepEqual(got, ListenerTLS{ClientAuth: tc.want}) {
				t.Fatalf("unexpected listener defaults: %+v, %v", got, err)
			}
		})
	}
}

func TestResolveListenerTLSIndependentPolicies(t *testing.T) {
	input := []byte(`{"tls":{
		"minVersion":1.3,
		"cipherSuitesTLS13":["TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256"],
		"supportedGroups":["SecP384r1MLKEM1024","X25519"],
		"serverSignatureAlgorithms":["ML-DSA-44","ed25519"],
		"clientAuth":{
			"mode":"requireAndVerify",
			"signatureAlgorithms":["SLH-DSA-SHAKE-256f","ML-DSA-65"],
			"certificateSignatureAlgorithms":["ML-DSA-87","rsa_pkcs1_sha256"]
		},
		"sessionTickets":false
	}}`)
	cfg, err := ParseConfigurationBytes(input, "listener.json")
	if err != nil {
		t.Fatal(err)
	}
	tickets := false
	want := ListenerTLS{
		CipherSuitesTLS13:                    []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256},
		SupportedGroups:                      []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519},
		ServerSignatureAlgorithms:            []uint16{uint16(tls.MLDSA44), uint16(tls.Ed25519)},
		ClientSignatureAlgorithms:            []uint16{0x091c, uint16(tls.MLDSA65)},
		ClientCertificateSignatureAlgorithms: []uint16{uint16(tls.MLDSA87), uint16(tls.PKCS1WithSHA256)},
		ClientAuth:                           tls.RequireAndVerifyClientCert,
		ClientAuthExplicit:                   true,
		SessionTickets:                       &tickets,
		Explicit:                             true,
	}
	for i := 0; i < 2; i++ {
		got, err := cfg.ResolveListenerTLS()
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected policy: %+v, %v", got, err)
		}
		got.SupportedGroups[0] = 0
		got.ClientSignatureAlgorithms[0] = 0
		*got.SessionTickets = true
	}
	out := cfg.TLS.TLSConfig()
	if out.ClientAuth != tls.NoClientCert || out.SessionTicketsDisabled ||
		len(out.CurvePreferences) != 0 || len(out.CipherSuites) != 0 {
		t.Fatal("listener limits leaked into outbound TLS")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := ParseConfigurationBytes(encoded, "listener.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := roundTrip.ResolveListenerTLS()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("policy changed on round trip: %+v, %v", got, err)
	}
}

func TestResolveListenerTLSSignatureSchemes(t *testing.T) {
	names := []string{
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s",
		"SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
		"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
		"SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
	}
	want := []uint16{
		0x0904, 0x0905, 0x0906,
		0x0911, 0x0912, 0x0913, 0x0914, 0x0915, 0x0916,
		0x0917, 0x0918, 0x0919, 0x091a, 0x091b, 0x091c,
	}
	cfg := Config{
		RequireClientCertificate: true,
		TLS: &TLSOptions{
			MinVersion:                1.3,
			ServerSignatureAlgorithms: names,
			ClientAuth: &TLSClientAuth{
				SignatureAlgorithms:            names,
				CertificateSignatureAlgorithms: names,
			},
		},
	}
	got, err := cfg.ResolveListenerTLS()
	if err != nil || !slices.Equal(got.ServerSignatureAlgorithms, want) ||
		!slices.Equal(got.ClientSignatureAlgorithms, want) ||
		!slices.Equal(got.ClientCertificateSignatureAlgorithms, want) ||
		got.ClientAuth != tls.RequireAndVerifyClientCert || got.ClientAuthExplicit {
		t.Fatalf("unexpected explicit PQ scheme policy: %+v, %v", got, err)
	}
}

func TestResolveListenerTLSRejectsInvalidJSON(t *testing.T) {
	for _, fragment := range []string{
		`"tls":null`, `"TLS":{}`, `"tls":{},"tls":{}`,
		`"requireClientCertificate":null`, `"pqClientTLSProfile":null`,
		`"requireClientCertificate":true,"requireClientCertificate":false`,
		`"pqClientTLSProfile":true,"pqClientTLSProfile":false`,
		`"pqClientTLSProfile":true`,
		`"requireClientCertificate":true,"pqClientTLSProfile":true,"tls":{"sessionTickets":true}`,
		`"requireClientCertificate":true,"tls":{"clientAuth":{"mode":"verifyIfGiven"}}`,
		`"tls":{"clientAuth":{"mode":"requireAndVerify"}},"requireClientCertificate":false`,
		`"tls":{"minVersion":1.3,"minVersion":1.2}`,
		`"tls":{"minVersion":1.4}`,
		`"tls":{"maxVersion":1.2,"supportedGroups":["X25519MLKEM768"]}`,
		`"tls":{"maxVersion":1.2,"cipherSuitesTLS13":["TLS_AES_256_GCM_SHA384"]}`,
		`"tls":{"cipherSuitesTLS13":["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}`,
		`"tls":{"cipherSuitesTLS13":[]}`, `"tls":{"cipherSuitesTLS13":null}`,
		`"tls":{"supportedGroups":["X25519","X25519"]}`,
		`"tls":{"supportedGroups":["unknown"]}`,
		`"tls":{"sessionTickets":null}`, `"tls":{"sessionTickets":"false"}`,
		`"tls":{"sessionTickets":false,"SessionTickets":true}`,
		`"tls":{"serverSignatureAlgorithms":["ML-DSA-87"]}`,
		`"tls":{"minVersion":1.3,"serverSignatureAlgorithms":["rsa_pkcs1_sha256"]}`,
		`"tls":{"minVersion":1.3,"serverSignatureAlgorithms":["HashSLH-DSA-SHA2-128s"]}`,
		`"tls":{"minVersion":1.3,"serverSignatureAlgorithms":["ML-DSA-87","ML-DSA-87"]}`,
		`"tls":{"minVersion":1.3,"clientAuth":{"signatureAlgorithms":["rsa_pkcs1_sha256"]}}`,
		`"tls":{"minVersion":1.3,"clientAuth":{"certificateSignatureAlgorithms":[null]}}`,
		`"tls":{"clientAuth":null}`, `"tls":{"clientAuth":{}}`,
		`"tls":{"clientAuth":{"mode":""}}`, `"tls":{"clientAuth":{"mode":"request"}}`,
		`"tls":{"clientAuth":{"mode":"none","mode":"requireAndVerify"}}`,
		`"tls":{"clientAuth":{"modE":"none"}}`,
		`"tls":{"minVersion":1.3,"clientAuth":{"mode":"none","signatureAlgorithms":["ed25519"]}}`,
		`"tls":{"minVersion":1.3,"clientAuth":{"signatureAlgorithms":["not-a-valid-scheme"]}}`,
	} {
		if _, err := ParseConfigurationBytes([]byte("{"+fragment+"}"), "listener.json"); err == nil {
			t.Errorf("accepted %s", fragment)
		} else if strings.Contains(err.Error(), "not-a-valid-scheme") {
			t.Error("invalid value copied into diagnostic")
		}
	}
}

func TestResolveListenerTLSModesAndBoundaries(t *testing.T) {
	for mode, expected := range map[string]tls.ClientAuthType{
		"none":             tls.NoClientCert,
		"verifyIfGiven":    tls.VerifyClientCertIfGiven,
		"requireAndVerify": tls.RequireAndVerifyClientCert,
	} {
		cfg := Config{TLS: &TLSOptions{ClientAuth: &TLSClientAuth{Mode: mode}}}
		got, err := cfg.ResolveListenerTLS()
		if err != nil || !got.Explicit || !got.ClientAuthExplicit || got.ClientAuth != expected {
			t.Fatalf("mode %s: %+v, %v", mode, got, err)
		}
		cfg.MTC = &MTCConfig{}
		if _, err := cfg.ResolveListenerTLS(); err == nil {
			t.Fatalf("MTC authority accepted %s", mode)
		}
	}
	cfg := Config{
		SkipValidation: true,
		TLS:            &TLSOptions{SupportedGroups: []string{}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("embedded authority ignored an explicit empty group list")
	}
}
