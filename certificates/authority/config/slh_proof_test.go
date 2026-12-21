// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func randomSLHProofAuthorityID(t *testing.T) string {
	t.Helper()
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value)
}

func TestSLHProofPolicyDefaultsAndRoundTrip(t *testing.T) {
	configuration := &Config{AuthorityConfig: &AuthConfig{}}
	defaults := configuration.EffectiveSLHProofPolicy()
	if defaults.JWSBytes != 96<<10 || defaults.CSRDERBytes != 96<<10 ||
		defaults.CertificateDERBytes != 64<<10 || defaults.ChainDERBytes != 256<<10 ||
		defaults.MaxCertificates != 4 || defaults.ApplicationBytes != 96<<10 ||
		defaults.BodyBytes != 768<<10 || defaults.ResolutionBytes != 768<<10 ||
		defaults.ResponseBytes != 1<<20 ||
		defaults.HeaderBytes != 16<<10 || defaults.Lifetime != 120*time.Second ||
		defaults.ClockSkew != 0 {
		t.Fatalf("unexpected SLH proof defaults: %+v", defaults)
	}
	bodyLimit := int64(512 << 10)
	resolutionLimit := int64(1 << 20)
	clockSkew := &provisioner.Duration{Duration: 5 * time.Second}
	configuration.AuthorityConfig.AuthorityID = randomSLHProofAuthorityID(t)
	configuration.AuthorityConfig.SLHProof = &SLHProofOptions{
		Enabled:            true,
		MaxBodyBytes:       &bodyLimit,
		MaxResolutionBytes: &resolutionLimit,
		ClockSkew:          clockSkew,
	}
	if err := configuration.ValidateSLHProofOptions(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.json")
	if err := configuration.Save(file); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfiguration(file)
	if err != nil {
		t.Fatal(err)
	}
	policy := loaded.EffectiveSLHProofPolicy()
	if loaded.AuthorityConfig.SLHProof == nil ||
		!loaded.AuthorityConfig.SLHProof.Enabled ||
		policy.BodyBytes != bodyLimit || policy.ResolutionBytes != resolutionLimit ||
		policy.ClockSkew != clockSkew.Duration ||
		policy.JWSBytes != defaults.JWSBytes {
		t.Fatalf("SLH proof policy changed after reload: %+v", policy)
	}
	loaded.AuthorityConfig.SLHProof.MaxResolutionBytes = nil
	if got := loaded.EffectiveSLHProofPolicy().ResolutionBytes; got != DefaultSLHProofResolutionBytes {
		t.Fatalf("old configuration changed its resolution default: %d", got)
	}
}

func TestSLHProofAuthorityIDRequiredOnlyWhenActive(t *testing.T) {
	validID := randomSLHProofAuthorityID(t)
	profile := slhdsa.Profiles()[0].String()
	for _, test := range []struct {
		name    string
		profile string
		enabled bool
		id      string
		active  bool
		invalid bool
	}{
		{"classic unchanged", "classic", false, "", false, false},
		{"classic opt in absent ID", "classic", true, "", true, true},
		{"classic opt in assigned ID", "classic", true, validID, true, false},
		{"SLH absent ID", profile, false, "", true, true},
		{"SLH unassigned ID", profile, false, unassignedSLHAuthorityID, true, true},
		{"SLH ID with padding", profile, false, " " + validID + " ", true, true},
		{"SLH assigned ID", profile, false, validID, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := &Config{AuthorityConfig: &AuthConfig{
				AuthorityID: test.id,
				X509Profile: test.profile,
				SLHProof:    &SLHProofOptions{Enabled: test.enabled},
			}}
			if configuration.SLHProofActive() != test.active {
				t.Fatal("incorrect SLH-DSA protocol activation")
			}
			if err := configuration.ValidateSLHProofIdentity(); (err != nil) != test.invalid {
				t.Fatalf("authority identity decision changed: %v", err)
			}
			if test.profile == "classic" {
				if err := configuration.ValidateX509Profile(); err != nil {
					t.Fatalf("offline profile validation changed: %v", err)
				}
			}
		})
	}
}

func TestSLHProofPolicyRejectsInvalidExplicitValues(t *testing.T) {
	zero := int64(0)
	negative := &provisioner.Duration{Duration: -time.Second}
	longSkew := &provisioner.Duration{Duration: 120 * time.Second}
	for _, test := range []struct {
		name    string
		options SLHProofOptions
	}{
		{"zero body", SLHProofOptions{MaxBodyBytes: &zero}},
		{"zero resolution", SLHProofOptions{MaxResolutionBytes: &zero}},
		{"zero token", SLHProofOptions{MaxJWSBytes: &zero}},
		{"negative skew", SLHProofOptions{ClockSkew: negative}},
		{"skew equals lifetime", SLHProofOptions{ClockSkew: longSkew}},
		{"zero certificate count", SLHProofOptions{MaxCertificates: new(int)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := &Config{AuthorityConfig: &AuthConfig{
				SLHProof: &test.options,
			}}
			if err := configuration.ValidateX509Profile(); err == nil {
				t.Fatal("invalid SLH proof option accepted")
			}
		})
	}
}
