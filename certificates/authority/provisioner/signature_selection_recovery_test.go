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
