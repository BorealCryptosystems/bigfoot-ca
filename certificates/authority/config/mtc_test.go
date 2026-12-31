// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func validMTCConfig(t *testing.T) *MTCConfig {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	second := &provisioner.Duration{Duration: time.Second}
	return &MTCConfig{
		Laboratory: true, ProvisionerID: "acme/mtc-test",
		CAID: []byte{1}, MirrorID: []byte{2}, LogNumber: 1,
		CAPublic:     caKey.Public().(*mldsa.PublicKey).Bytes(),
		MirrorPublic: mirrorKey.Public().(*mldsa.PublicKey).Bytes(),
		SigningKey:   "mtc-key.pem",
		ViewStore:    &db.Config{Type: "bbolt", DataSource: "view.db"}, GuardURL: "https://127.0.0.1:8443",
		MirrorURL: "https://localhost:8444", TransportRoot: "root.pem",
		GuardClientCert: "guard-client.crt", GuardClientKey: "guard-client.key",
		MirrorClientCert: "mirror-client.crt", MirrorClientKey: "mirror-client.key",
		MaxEntries: 8, MaxBatch: 2, MaxOutstanding: 2,
		CompletionPageSize: 2, CheckpointInterval: second,
		LandmarkCadence: second, LandmarkInterval: second,
		MaxLifetime: second, CompletionInterval: second,
		TransportTimeout: second, TransportMaxRequestBytes: 8192,
		TransportMaxResponseBytes: 8192,
	}
}

func TestMTCConfigValidation(t *testing.T) {
	base := validMTCConfig(t)
	if err := base.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("complete local MTC configuration rejected: %v", err)
	}
	checks := map[string]func(*MTCConfig){
		"months without issuer": func(c *MTCConfig) { c.CertificateValidityMonths = 3 },
		"negative months":       func(c *MTCConfig) { c.CertificateValidityMonths = -1 },
		"missing signer":        func(c *MTCConfig) { c.SigningKey = "" },
		"same identity":         func(c *MTCConfig) { c.MirrorID = c.CAID },
		"invalid public key":    func(c *MTCConfig) { c.MirrorPublic = []byte{1} },
		"same public key":       func(c *MTCConfig) { c.MirrorPublic = c.CAPublic },
		"remote guard in lab":   func(c *MTCConfig) { c.GuardURL = "https://example.test" },
		"missing interval":      func(c *MTCConfig) { c.CheckpointInterval = nil },
		"missing request bound": func(c *MTCConfig) { c.TransportMaxRequestBytes = 0 },
		"log capacity exceeds serial space": func(c *MTCConfig) {
			c.MaxEntries = 1 << 48
		},
	}
	for name, mutate := range checks {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			mutate(&candidate)
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
				t.Fatal("unsafe MTC configuration accepted")
			}
		})
	}
	if err := base.ValidateForDatabase("0.0.0.0:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
		t.Fatal("laboratory CA accepted a public listener")
	}
	remote := *base
	remote.Laboratory = false
	remote.GuardURL = "https://guard.example.test:8443"
	remote.MirrorURL = "https://mirror.example.test:8444"
	if err := remote.ValidateForDatabase("0.0.0.0:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("nonlocal MTC CA configuration rejected: %v", err)
	}
	remote.GuardURL = "http://guard.example.test:8443"
	if err := remote.ValidateForDatabase("0.0.0.0:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
		t.Fatal("nonlocal guard without TLS accepted")
	}
}

func TestMTCDistributionConfigValidation(t *testing.T) {
	base := validMTCConfig(t)
	base.Distribution = &MTCDistributionConfig{
		Address: "127.0.0.1:9001", ServerCert: "server.crt",
		ServerKey: "server.key", ClientRoot: "client-root.crt",
		ReaderCerts: []string{"reader.crt"}, MaxResponseBytes: 65536,
		MaxConcurrent: 2, MaxActiveLandmarks: 8,
		ReadHeaderTimeout: &provisioner.Duration{Duration: time.Second},
		ReadTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
		WriteTimeout:      &provisioner.Duration{Duration: 2 * time.Second},
		IdleTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
	}
	if err := base.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("private distribution configuration rejected: %v", err)
	}
	checks := map[string]func(*MTCDistributionConfig){
		"trust update without generation": func(c *MTCDistributionConfig) { c.TrustUpdateOrigin = "https://localhost:9001" },
		"invalid trust update origin":     func(c *MTCDistributionConfig) { c.TrustUpdateOrigin = "http://localhost:9001/path" },
		"public listener":                 func(c *MTCDistributionConfig) { c.Address = "0.0.0.0:9001" },
		"remote server name":              func(c *MTCDistributionConfig) { c.ServerName = "distribution.example.test" },
		"shared port":                     func(c *MTCDistributionConfig) { c.Address = "127.0.0.1:9000" },
		"missing key":                     func(c *MTCDistributionConfig) { c.ServerKey = "" },
		"missing reader":                  func(c *MTCDistributionConfig) { c.ReaderCerts = nil },
		"unbounded response":              func(c *MTCDistributionConfig) { c.MaxResponseBytes = 0 },
		"missing deadline":                func(c *MTCDistributionConfig) { c.WriteTimeout = nil },
		"header exceeds read": func(c *MTCDistributionConfig) {
			c.ReadTimeout = &provisioner.Duration{Duration: time.Millisecond}
		},
	}
	for name, mutate := range checks {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			copy := *base.Distribution
			candidate.Distribution = &copy
			mutate(&copy)
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
				t.Fatal("unsafe private distribution configuration accepted")
			}
		})
	}
	remote := *base
	remote.Laboratory = false
	copy := *base.Distribution
	remote.Distribution = &copy
	copy.Address = "0.0.0.0:9001"
	copy.ServerName = "distribution.example.test"
	if err := remote.ValidateForDatabase("0.0.0.0:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("nonlocal private distribution rejected: %v", err)
	}
	copy.ServerName = ""
	if err := remote.ValidateForDatabase("0.0.0.0:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
		t.Fatal("wildcard distribution without server name accepted")
	}
}

func TestMTCPublicDistributionConfigValidation(t *testing.T) {
	base := validMTCConfig(t)
	base.Public = &MTCPublicDistributionConfig{
		PrefixURL:          "https://ca.example.test/mtc",
		CRLURL:             "https://ca.example.test/crl",
		Address:            "127.0.0.1:9002",
		ServerCert:         "public.crt",
		ServerKey:          "public.key",
		MaxResponseBytes:   1 << 20,
		MaxConcurrent:      2,
		MaxActiveLandmarks: 8,
		MaxCheckpointAge:   &provisioner.Duration{Duration: 2 * time.Minute},
		PromotionInterval:  &provisioner.Duration{Duration: 30 * time.Second},
		ReadHeaderTimeout:  &provisioner.Duration{Duration: time.Second},
		ReadTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
		WriteTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
		IdleTimeout:        &provisioner.Duration{Duration: 2 * time.Second},
	}
	if err := base.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("public distribution configuration rejected: %v", err)
	}
	t.Run("LDP independent cadence", func(t *testing.T) {
		cfg := *base
		public := *base.Public
		cfg.Public = &public
		cfg.LDP = &MTCLDPConfig{ExperimentalOID: "1.3.6.1.4.1.68084.1.2.2.1.1", MaxExtensionBytes: 512}
		store := &db.Config{Type: "bbolt", DataSource: "authority.db"}
		check := func(valid bool) {
			t.Helper()
			if (cfg.ValidateForDatabase("127.0.0.1:9000", store) == nil) != valid {
				t.Fatalf("unexpected validity, expected %v", valid)
			}
		}
		for _, interval := range []time.Duration{time.Second, 5 * time.Minute, 0, -time.Second} {
			public.LDPCheckpointInterval = &provisioner.Duration{Duration: interval}
			check(interval > 0)
		}
		public.LDPCheckpointInterval = &provisioner.Duration{Duration: time.Second}
		public.MaxActiveLandmarks = 257
		check(false)
		public.MaxActiveLandmarks = 256
		check(true)
		public.WriteTimeout = &provisioner.Duration{Duration: 118 * time.Second}
		check(true)
		public.WriteTimeout.Duration++
		check(false)
		public.WriteTimeout = &provisioner.Duration{Duration: 2 * time.Second}
		public.MaxCheckpointAge = &provisioner.Duration{Duration: 2 * time.Second}
		check(false)
		public.MaxCheckpointAge = base.Public.MaxCheckpointAge
		cfg.LDP = nil
		check(false)
	})
	t.Run("family LDP capacity", func(t *testing.T) {
		cfg := *base
		cfg.MaxActiveLandmarks = 8
		cfg.LDP = &MTCLDPConfig{ExperimentalOID: "1.3.6.1.4.1.68084.1.2.2.1.1"}
		store := &db.Config{Type: "bbolt", DataSource: "authority.db"}
		for _, end := range []uint16{10, 100, 1000, 10000} {
			cfg.LastLogNumber = end
			uri, err := cfg.LDPBaseURIForLog(end)
			if err != nil {
				t.Fatal(err)
			}
			ext, err := ldp.BuildExtension(cfg.LDP.ExperimentalOID, []string{uri}, 1, 512)
			if err != nil {
				t.Fatal(err)
			}
			cfg.LDP.MaxExtensionBytes = len(ext.Value)
			if err := cfg.ValidateForDatabase("127.0.0.1:9000", store); err != nil {
				t.Fatal(err)
			}
			cfg.LDP.MaxExtensionBytes--
			if err := cfg.ValidateForDatabase("127.0.0.1:9000", store); err == nil {
				t.Errorf("accepted LDP budget too small for log %d", end)
			}
			cfg.LastLogNumber--
			if err := cfg.ValidateForDatabase("127.0.0.1:9000", store); err != nil {
				t.Fatal(err)
			}
		}
	})
	for name, mutate := range map[string]func(*MTCPublicDistributionConfig){
		"missing prefix URL": func(p *MTCPublicDistributionConfig) { p.PrefixURL = "" },
		"missing CRL URL":    func(p *MTCPublicDistributionConfig) { p.CRLURL = "" },
		"foreign CRL URL":    func(p *MTCPublicDistributionConfig) { p.CRLURL = "https://other.example.test/crl" },
		"non TLS prefix URL": func(p *MTCPublicDistributionConfig) { p.PrefixURL = "http://ca.example.test/mtc" },
		"shared CA address":  func(p *MTCPublicDistributionConfig) { p.Address = "127.0.0.1:9000" },
		"expired before promotion": func(p *MTCPublicDistributionConfig) {
			p.PromotionInterval = p.MaxCheckpointAge
		},
		"no response bound": func(p *MTCPublicDistributionConfig) { p.MaxResponseBytes = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			public := *base.Public
			candidate.Public = &public
			mutate(&public)
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
				t.Fatal("invalid public distribution configuration accepted")
			}
		})
	}
}

func TestMTCLifecycleConfigValidation(t *testing.T) {
	base := validMTCConfig(t)
	base.Distribution = &MTCDistributionConfig{
		Address: "127.0.0.1:9001", ServerCert: "server.crt",
		ServerKey: "server.key", ClientRoot: "root.crt",
		ReaderCerts:      []string{"reader.crt"},
		MaxResponseBytes: 65536, MaxConcurrent: 2, MaxActiveLandmarks: 8,
		ReadHeaderTimeout: &provisioner.Duration{Duration: time.Second},
		ReadTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
		WriteTimeout:      &provisioner.Duration{Duration: 2 * time.Second},
		IdleTimeout:       &provisioner.Duration{Duration: 2 * time.Second},
	}
	base.Lifecycle = &MTCLifecycleConfig{
		ClientCert: "reader.crt", ClientKey: "reader.key",
		StateStore:   &db.Config{Type: "bbolt", DataSource: "state.db"},
		AnchorStore:  &db.Config{Type: "bbolt", DataSource: "anchor.db"},
		PolicyDigest: make([]byte, 32), MaxPolicyBytes: 65536,
		MaxCheckpointBytes: 65536, MaxLandmarkBytes: 65536,
		MaxActiveLandmarks: 8, MaxTileRequests: 32,
		MaxCheckpointAge: &provisioner.Duration{Duration: time.Hour},
		MaxFutureSkew:    &provisioner.Duration{Duration: time.Minute},
		MaxProofBytes:    65536, MaxProofHeaderBytes: 16384,
		MaxProofLifetime: &provisioner.Duration{Duration: 2 * time.Minute},
		ProofClockSkew:   &provisioner.Duration{Duration: time.Second},
		MaxReplayRecords: 8,
	}
	if err := base.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err != nil {
		t.Fatalf("complete lifecycle configuration rejected: %v", err)
	}
	for name, mutate := range map[string]func(*MTCConfig){
		"missing distribution": func(c *MTCConfig) { c.Distribution = nil },
		"shared trust path":    func(c *MTCConfig) { c.Lifecycle.AnchorStore = c.Lifecycle.StateStore },
		"missing digest":       func(c *MTCConfig) { c.Lifecycle.PolicyDigest = nil },
		"unbounded proof":      func(c *MTCConfig) { c.Lifecycle.MaxProofBytes = 0 },
		"header exceeds proof": func(c *MTCConfig) { c.Lifecycle.MaxProofHeaderBytes = 65537 },
		"subsecond lifetime": func(c *MTCConfig) {
			c.Lifecycle.MaxProofLifetime = &provisioner.Duration{Duration: time.Nanosecond}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			copy := *base.Lifecycle
			candidate.Lifecycle = &copy
			mutate(&candidate)
			if err := candidate.ValidateForDatabase("127.0.0.1:9000", &db.Config{Type: "bbolt", DataSource: "authority.db"}); err == nil {
				t.Fatal("invalid lifecycle validation configuration accepted")
			}
		})
	}
}

func TestMTCJSONRefusesAmbiguousOrUnknownFields(t *testing.T) {
	valid := []byte(`{"mtc":{"laboratory":true}}`)
	if err := checkProfileJSON(bytes.NewReader(valid)); err != nil {
		t.Fatalf("unambiguous MTC object rejected: %v", err)
	}
	for _, input := range []string{
		`{"mtc":null}`,
		`{"mtc":{"laboratory":true},"mtc":{"laboratory":false}}`,
		`{"mtc":{"laboratory":true,"laboratory":false}}`,
		`{"mtc":{"laboratory":true,"unknown":1}}`,
	} {
		if err := checkProfileJSON(bytes.NewReader([]byte(input))); err == nil {
			t.Fatalf("ambiguous MTC JSON accepted: %s", input)
		}
	}
}
