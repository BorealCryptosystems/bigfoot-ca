// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKEMDecisionAttributionName(t *testing.T) {
	base := KEMIssuanceDecision{
		AttributionName:   "original",
		AttributionHash:   strings.Repeat("a", 64),
		OrderBinding:      strings.Repeat("b", 64),
		Serial:            "1",
		IssuerFingerprint: [32]byte{1},
		DecisionHash:      [32]byte{2},
	}
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"ordinary", "original", true},
		{"unicode", "émission", true},
		{"missing", "", false},
		{"long-supported", strings.Repeat("x", 3000), true},
		{"oversized", strings.Repeat("x", 4097), false},
		{"escaped-oversized", strings.Repeat("\x00", 700), false},
		{"invalid-utf8", string([]byte{0xff}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			d.AttributionName = tc.value
			if d.Valid() != tc.valid {
				t.Fatalf("name validation differs: want %v", tc.valid)
			}
			if tc.valid {
				raw, err := json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}
				var restored KEMIssuanceDecision
				if err := json.Unmarshal(raw, &restored); err != nil {
					t.Fatal(err)
				}
				if restored != d || !restored.Valid() {
					t.Fatal("decision changed across encoding")
				}
			}
		})
	}
	unbound := base
	unbound.OrderBinding, unbound.AttributionHash = "", ""
	if unbound.Valid() {
		t.Fatal("unbound decision accepted bound attribution")
	}
	unbound.AttributionName = ""
	if !unbound.Valid() {
		t.Fatal("ordinary KEM decision refused")
	}
}
