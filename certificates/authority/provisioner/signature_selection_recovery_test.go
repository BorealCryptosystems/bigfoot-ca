// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import "testing"

// Selection uses the same real provisioner policy as new issuance, without
// treating the lack of a new-effect mandate as a prohibition on recovery.
func TestSignatureSelectionForRecovery(t *testing.T) {
	for _, tc := range []struct {
		name            string
		policy          *SignaturePolicy
		issuer, subject string
		allowed         bool
	}{
		{"classic-default", nil, "classic", "ECDSA", true},
		{"pq-default-rejects-other", nil, "ML-DSA-44", "ECDSA", false},
		{"explicit-profile-overrides-default", &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}, "ML-DSA-44", "ECDSA", true},
		{"empty-list-invalid", &SignaturePolicy{}, "classic", "ECDSA", false},
		{"profile-denied", &SignaturePolicy{AllowedProfiles: []string{"RSA"}}, "classic", "ECDSA", false},
		{"no-new-issue", &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"renew"}}, "classic", "ECDSA", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &ACME{SignaturePolicy: tc.policy}
			if got := AllowsSignatureSubjectSelection(p, tc.issuer, tc.subject); got != tc.allowed {
				t.Fatalf("selection = %v, want %v", got, tc.allowed)
			}
		})
	}
}

// Classical issuer profiles are canonicalized to "classic" by the authority;
// RSA/ECDSA/Ed25519 here name subject keys, not issuer configuration profiles.
func TestSignatureSelectionAndIssuanceAgree(t *testing.T) {
	subjects := []string{"RSA", "ECDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHA2-128s", "id-MLDSA44-Ed25519-SHA512"}
	issuers := append([]string{"classic"}, subjects[3:]...)

	for _, kind := range []string{"ACME", "JWK"} {
		t.Run(kind, func(t *testing.T) {
			allowed, denied := 0, 0
			for _, issuer := range issuers {
				for _, subject := range subjects {
					policies := []struct {
						name  string
						value *SignaturePolicy
					}{
						{"default", nil},
						{"explicit", &SignaturePolicy{AllowedProfiles: []string{subject}}},
						{"explicit-other", &SignaturePolicy{AllowedProfiles: []string{"RSA"}}},
						{"empty", &SignaturePolicy{}},
					}
					for _, policy := range policies {
						var p Interface = &ACME{SignaturePolicy: policy.value}
						if kind == "JWK" {
							p = &JWK{SignaturePolicy: policy.value}
						}
						selected := AllowsSignatureSubjectSelection(p, issuer, subject)
						issued := AllowsSignatureSubject(p, issuer, subject)
						if selected {
							allowed++
						} else {
							denied++
						}
						t.Run(issuer+"/"+subject+"/"+policy.name, func(t *testing.T) {
							if selected != issued {
								t.Fatal("recovery selection diverged from the shared issuance rule")
							}
							if policy.name == "empty" || policy.name == "explicit-other" && subject != "RSA" {
								if selected {
									t.Fatal("excluded subject was accepted")
								}
							}
						})
					}
				}
			}
			if allowed == 0 || denied == 0 {
				t.Fatalf("corpus must exercise both outcomes: allowed=%d denied=%d", allowed, denied)
			}
		})
	}
}

// These expected defaults are documented independently of the shared code:
// docs/composite-profiles.md, "Provisioner configuration", and
// docs/signature-subjects.md, "Inspect and restrict issuance" and
// "Select an enrollment method for an SLH-DSA subject".
func TestSignatureSelectionExpectedPolicy(t *testing.T) {
	cases := []struct {
		name    string
		issuer  string
		subject string
		policy  *SignaturePolicy
		jwk     bool
		allowed bool
	}{
		{"classic-default", "classic", "ECDSA", nil, false, true},
		{"same-ml-dsa", "ML-DSA-44", "ML-DSA-44", nil, false, true},
		{"acme-default-denies-classic", "ML-DSA-44", "ECDSA", nil, false, false},
		{"explicit-classic", "ML-DSA-44", "ECDSA", &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}, false, true},
		{"jwk-default-slh", "ML-DSA-44", "SLH-DSA-SHA2-128s", nil, true, true},
		{"jwk-default-denies-classic", "ML-DSA-44", "ECDSA", nil, true, false},
		{"empty", "classic", "ECDSA", &SignaturePolicy{}, false, false},
		{"excluded", "classic", "ECDSA", &SignaturePolicy{AllowedProfiles: []string{"RSA"}}, true, false},
		{"jwk-explicit-classic", "classic", "ECDSA", &SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}, true, true},
		{"unknown-subject", "classic", "unknown", nil, false, false},
		{"acme-slh-subject-needs-list", "classic", "SLH-DSA-SHA2-128s", nil, false, false},
		{"acme-slh-issuer-denies-classic", "SLH-DSA-SHA2-128s", "ECDSA", nil, false, false},
		{"acme-same-slh", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", nil, false, true},
		{"acme-composite-issuer-needs-list", "id-MLDSA44-Ed25519-SHA512", "ECDSA", nil, false, false},
		{"acme-composite-subject-needs-list", "classic", "id-MLDSA44-Ed25519-SHA512", nil, false, false},
		{"acme-same-composite", "id-MLDSA44-Ed25519-SHA512", "id-MLDSA44-Ed25519-SHA512", nil, false, true},
		{"classic-to-ml-dsa", "classic", "ML-DSA-44", nil, false, true},
		{"ml-dsa-parameters-differ", "ML-DSA-44", "ML-DSA-65", nil, false, false},
		{"jwk-other-slh", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", nil, true, true},
		{"unknown-issuer", "unknown", "ECDSA", nil, false, false},
		{"implicit-classic-issuer", "", "ECDSA", nil, false, true},
		{"duplicate-list", "classic", "ECDSA", &SignaturePolicy{AllowedProfiles: []string{"ECDSA", "ECDSA"}}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p Interface = &ACME{SignaturePolicy: tc.policy}
			if tc.jwk {
				p = &JWK{SignaturePolicy: tc.policy}
			}
			if got := AllowsSignatureSubjectSelection(p, tc.issuer, tc.subject); got != tc.allowed {
				t.Fatalf("selection=%v, expected=%v", got, tc.allowed)
			}
			if got := AllowsSignatureSubject(p, tc.issuer, tc.subject); got != tc.allowed {
				t.Fatalf("issuance=%v, expected=%v", got, tc.allowed)
			}
		})
	}
}
