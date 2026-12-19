// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
)

func TestValidateListenerAddresses(t *testing.T) {
	base := Config{
		Address:       "127.0.0.1:9000",
		ACMEAddress:   "127.0.0.1:9001",
		ACMEPublicURL: "https://ca.example.test",
	}
	if err := base.ValidateListenerAddresses(); err != nil {
		t.Fatalf("separate listeners and public origin rejected: %v", err)
	}
	cases := map[string]func(*Config){
		"missing origin":              func(c *Config) { c.ACMEPublicURL = "" },
		"HTTP origin":                 func(c *Config) { c.ACMEPublicURL = "http://ca.example.test" },
		"origin path":                 func(c *Config) { c.ACMEPublicURL = "https://ca.example.test/acme" },
		"origin userinfo":             func(c *Config) { c.ACMEPublicURL = "https://user@ca.example.test" },
		"origin query":                func(c *Config) { c.ACMEPublicURL = "https://ca.example.test?x=1" },
		"origin invalid port":         func(c *Config) { c.ACMEPublicURL = "https://ca.example.test:99999" },
		"origin empty host":           func(c *Config) { c.ACMEPublicURL = "https://:443" },
		"origin empty port":           func(c *Config) { c.ACMEPublicURL = "https://ca.example.test:" },
		"origin encoded slash":        func(c *Config) { c.ACMEPublicURL = "https://ca%2Fother.example" },
		"origin encoded space":        func(c *Config) { c.ACMEPublicURL = "https://ca%20other.example" },
		"origin encoded Unicode":      func(c *Config) { c.ACMEPublicURL = "https://%C3%BC.example" },
		"origin Unicode":              func(c *Config) { c.ACMEPublicURL = "https://bücher.example" },
		"origin uppercase":            func(c *Config) { c.ACMEPublicURL = "https://CA.example.test" },
		"origin final dot":            func(c *Config) { c.ACMEPublicURL = "https://ca.example.test." },
		"origin default port":         func(c *Config) { c.ACMEPublicURL = "https://ca.example.test:443" },
		"origin padded port":          func(c *Config) { c.ACMEPublicURL = "https://ca.example.test:00443" },
		"origin numeric final label":  func(c *Config) { c.ACMEPublicURL = "https://ca.example.123" },
		"origin hexadecimal host":     func(c *Config) { c.ACMEPublicURL = "https://0x7f000001" },
		"origin noncanonical IPv6":    func(c *Config) { c.ACMEPublicURL = "https://[0:0:0:0:0:0:0:1]" },
		"origin empty fragment":       func(c *Config) { c.ACMEPublicURL = "https://ca.example.test#" },
		"same socket":                 func(c *Config) { c.ACMEAddress = c.Address },
		"same port with leading zero": func(c *Config) { c.ACMEAddress = "127.0.0.1:09000" },
		"IPv4 wildcard":               func(c *Config) { c.ACMEAddress = ":9000" },
		"IPv6 wildcard":               func(c *Config) { c.ACMEAddress = "[::]:9000" },
		"mapped IPv4":                 func(c *Config) { c.ACMEAddress = "[::ffff:127.0.0.1]:9000" },
		"name case and final dot": func(c *Config) {
			c.Address = "LOCALHOST.:9000"
			c.ACMEAddress = "localhost:9000"
		},
		"metrics overlap": func(c *Config) { c.MetricsAddress = "0.0.0.0:9001" },
		"CRL HTTP overlap": func(c *Config) {
			c.InsecureAddress = "127.0.0.1:9001"
			c.CRL = &CRLConfig{Enabled: true}
		},
		"MTC distribution overlap": func(c *Config) {
			c.MTC = &MTCConfig{Distribution: &MTCDistributionConfig{Address: "127.0.0.1:9001"}}
		},
		"invalid listen port": func(c *Config) { c.ACMEAddress = "127.0.0.1:99999" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			change(&cfg)
			if err := cfg.ValidateListenerAddresses(); err == nil {
				t.Fatal("invalid listener configuration accepted")
			}
		})
	}
	if err := (&Config{
		Address: "127.0.0.1:0", ACMEAddress: "127.0.0.1:0",
		ACMEPublicURL: "https://ca.example.test",
	}).ValidateListenerAddresses(); err != nil {
		t.Fatalf("ephemeral test listeners rejected unexpectedly: %v", err)
	}
	for _, origin := range []string{
		"https://ca.example.test",
		"https://[::1]:9443",
		"https://127.0.0.1:8443",
	} {
		cfg := base
		cfg.ACMEPublicURL = origin
		if err := cfg.ValidateListenerAddresses(); err != nil {
			t.Errorf("valid origin %q rejected: %v", origin, err)
		}
	}
}
