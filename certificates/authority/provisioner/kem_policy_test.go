// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"encoding/json"
	"testing"
)

func TestKEMProfilePolicy(t *testing.T) {
	const config = `{"kemEnrollment":{"allowedMethods":["acme-pop-01"],"defaultMethod":"acme-pop-01","requireCryptographicProof":true},"kemPolicy":{"allowedProfiles":["ML-KEM-768"],"requireCompositeIssuer":true}}`
	var p ACME
	if p.PoPEnabled() || p.AllowsPoPProfile("ML-KEM-768") || p.ValidateKEMPolicy(false) != nil {
		t.Fatal("unconfigured method must be disabled")
	}
	if err := json.Unmarshal([]byte(config), &p); err != nil {
		t.Fatal(err)
	}
	if p.ValidateKEMPolicy(true) != nil || p.ValidateKEMPolicy(false) == nil ||
		!p.AllowsPoPProfile("ML-KEM-768") || p.AllowsPoPProfile("ML-KEM-512") {
		t.Fatal("issuer and subject constraints must be independent")
	}
	for _, mutate := range []func(*ACME){
		func(p *ACME) { p.KEMEnrollment = nil },
		func(p *ACME) { p.KEMPolicy = nil },
		func(p *ACME) { p.KEMPolicy.AllowAlgorithmFallback = true },
		func(p *ACME) { p.KEMPolicy.RequireCompositeSubject = true },
		func(p *ACME) { p.KEMPolicy.AllowedProfiles = nil },
		func(p *ACME) { p.KEMPolicy.AllowedProfiles = []string{"unknown"} },
		func(p *ACME) { p.KEMPolicy.AllowedProfiles = []string{"ML-KEM-768", "ML-KEM-768"} },
		func(p *ACME) { p.KEMEnrollment.RequireCryptographicProof = false },
		func(p *ACME) { p.KEMEnrollment.DefaultMethod = "cmp" },
		func(p *ACME) { p.KEMEnrollment.AllowedMethods = []string{"acme-pop-01", "rfc9883"} },
	} {
		var bad ACME
		if err := json.Unmarshal([]byte(config), &bad); err != nil {
			t.Fatal(err)
		}
		mutate(&bad)
		if bad.ValidateKEMPolicy(true) == nil || bad.PoPEnabled() || bad.AllowsPoPProfile("ML-KEM-768") {
			t.Fatal("invalid KEM policy admitted")
		}
	}
}
