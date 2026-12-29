// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package database

import (
	"errors"
	"testing"
)

func TestMTCTrustComparisonBounds(t *testing.T) {
	for table, fields := range map[string]map[string]int{
		"bigfoot_mtc_generation_v1": {"identity": 32, "role": 1, "format": 1, "policy": 4 << 20, "security": 4 << 20},
		"bigfoot_mtc_trust_v1":      {"identity": 255, "role": 16, "policy": 4 << 20, "checkpoint": 40, "crl": 80},
	} {
		for field, bound := range fields {
			limit, err := MTCTrustCompareLimit([]byte(table), []byte(field))
			if err != nil || limit != bound {
				t.Fatal(table, field, limit, err)
			}
			value := make([]byte, bound+1)
			if err := ValidateMTCTrustComparison([]byte(table), []byte(field), nil, value[:bound]); err != nil {
				t.Fatal("boundary refused", table, field, err)
			}
			if err := ValidateMTCTrustComparison([]byte(table), []byte(field), value); !errors.Is(err, ErrMTCTrustValue) {
				t.Fatal("oversized value accepted", table, field, err)
			}
		}
		for _, key := range []string{"", "foreign", "identity\x00", "IDENTITY"} {
			if _, err := MTCTrustCompareLimit([]byte(table), []byte(key)); !errors.Is(err, ErrMTCTrustKey) {
				t.Fatal("unknown key became unbounded", err)
			}
			if err := ValidateMTCTrustComparison([]byte(table), []byte(key), nil); !errors.Is(err, ErrMTCTrustKey) {
				t.Fatal("unknown absent-row comparison accepted", err)
			}
		}
	}
	if bound, err := MTCTrustCompareLimit([]byte("unrelated"), nil); err != nil || bound != 0 {
		t.Fatal("unrelated storage contract changed", err)
	}
}
