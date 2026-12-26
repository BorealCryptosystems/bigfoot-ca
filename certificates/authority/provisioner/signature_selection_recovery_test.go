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
						t.Run(issuer+"/"+subject+"/"+policy.name, func(t *testing.T) {
							selected := AllowsSignatureSubjectSelection(p, issuer, subject)
							issued := AllowsSignatureSubject(p, issuer, subject)
							if selected != issued {
								t.Fatal("recovery selection diverged from the shared issuance rule")
							}
							if selected {
								allowed++
							} else {
								denied++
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
