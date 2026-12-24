// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"errors"
	"strings"
	"testing"
)

func TestIdentityActivationParity(t *testing.T) {
	active := &ACME{ID: "first", Type: "ACME", Name: "alpha"}
	cases := []struct {
		name        string
		provisioner Interface
		conflict    bool
	}{
		{"duplicate id", &X5C{ID: "first", Name: "beta"}, true},
		{"duplicate name", &X5C{ID: "second", Name: "alpha"}, true},
		{"cross-type token", &OIDC{ID: "second", Name: "beta", ClientID: "acme/alpha"}, true},
		{"separate namespaces", &OIDC{ID: "alpha", Name: "first", ClientID: "alpha"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := List{active, tc.provisioner}
			bad := list.ValidateIdentities() != nil
			collection := NewCollection(Audiences{})
			if err := collection.Store(active); err != nil {
				t.Fatal(err)
			}
			if bad != tc.conflict || (collection.Store(tc.provisioner) != nil) != bad {
				t.Fatal("offline and activation decisions differ")
			}
			if bad {
				if p, ok := collection.LoadByName("alpha"); !ok || p != active {
					t.Fatal("failed insertion changed the live entry")
				}
			}
		})
	}
	for _, p := range []Interface{nil, (*JWK)(nil), &JWK{Name: "keyless"}} {
		if (List{p}).ValidateIdentities() == nil {
			t.Fatal("invalid identity accepted")
		}
	}
}

func TestIdentityReuseAfterUpdate(t *testing.T) {
	collection := NewCollection(Audiences{})
	first := &ACME{ID: "one", Name: "first"}
	other := &ACME{ID: "two", Name: "other"}
	for _, p := range (List{first, other}) {
		if err := collection.Store(p); err != nil {
			t.Fatal(err)
		}
		if err := collection.Update(p); err != nil {
			t.Fatal(err)
		}
	}
	renamed := &ACME{ID: "one", Name: "other"}
	if collection.Update(renamed) == nil {
		t.Fatal("renamed over another entry")
	}
	if p, ok := collection.LoadByTokenID("acme/first"); !ok || p != first {
		t.Fatal("lost old token")
	}
	if err := collection.Remove(other.ID); err != nil {
		t.Fatal(err)
	}
	if err := collection.Update(renamed); err != nil {
		t.Fatal(err)
	}
	if err := collection.Store(&ACME{ID: "two", Name: "first"}); err != nil {
		t.Fatal(err)
	}
}

func TestPoPKeyUsageIntersection(t *testing.T) {
	p := &ACME{Name: "orders", Type: "ACME", SignaturePolicy: &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedKeyUsages: []string{"digitalSignature"}}}
	if p.ValidateProfileSettings(false) != nil || p.PoPEnabled() {
		t.Fatal("signature-only policy changed")
	}
	p.KEMEnrollment = &KEMEnrollment{AllowedMethods: []string{acmePoPMethod}, DefaultMethod: acmePoPMethod, RequireCryptographicProof: true}
	p.KEMPolicy = &KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}}
	var conflict *ConfigurationConflict
	if err := p.ValidateProfileSettings(false); !errors.As(err, &conflict) || !strings.Contains(err.Error(), "keyEncipherment") || p.PoPEnabled() || p.AllowsPoPProfile("ML-KEM-768") || p.Init(Config{}) == nil {
		t.Fatal("unusable enrollment advertised")
	}
	for _, ku := range [][]string{nil, {"digitalSignature", "keyEncipherment"}} {
		p.SignaturePolicy.AllowedKeyUsages = ku
		if p.ValidateProfileSettings(false) != nil || !p.AllowsPoPProfile("ML-KEM-768") || p.AllowsPoPProfile("ML-KEM-1024") {
			t.Fatal("unexpected enrollment decision")
		}
	}
}
