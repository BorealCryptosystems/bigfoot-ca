// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
)

func TestMTCACapabilityRange(t *testing.T) {
	// Independent ASN.1 vector: ML-DSA-44 without parameters, logs 1..3,
	// and eight entries in the final log. The range is inclusive.
	want, err := hex.DecodeString("301f300b0609608648016503040311020701000000000000020703000000000007")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeMTCACapabilityRange(1, 3, 8)
	if err != nil || !bytes.Equal(encoded, want) {
		t.Fatalf("capability differs from independent vector: %x, %v", encoded, err)
	}
	for _, tc := range []struct {
		name    string
		first   uint16
		last    uint16
		entries uint64
		valid   bool
	}{
		{"single", 1, 1, 8, true},
		{"several", 1, 3, 8, true},
		{"last", 65535, 65535, 1<<48 - 1, true},
		{"all", 1, 65535, 1<<48 - 1, true},
		{"zero first", 0, 1, 8, false},
		{"zero last", 1, 0, 8, false},
		{"reversed", 3, 2, 8, false},
		{"zero capacity", 1, 2, 0, false},
		{"overflow capacity", 1, 2, 1 << 48, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := EncodeMTCACapabilityRange(tc.first, tc.last, tc.entries)
			if (err == nil) != tc.valid {
				t.Fatalf("validity: %v", err)
			}
			if !tc.valid {
				return
			}
			min := new(big.Int).Lsh(new(big.Int).SetUint64(uint64(tc.first)), 48)
			max := new(big.Int).Add(new(big.Int).Lsh(new(big.Int).SetUint64(uint64(tc.last)), 48),
				new(big.Int).SetUint64(tc.entries-1))
			if !validMTCACapability(value, min) || !validMTCACapability(value, max) ||
				validMTCACapability(value, new(big.Int).Sub(min, big.NewInt(1))) ||
				validMTCACapability(value, new(big.Int).Add(max, big.NewInt(1))) {
				t.Fatal("serial interval boundary mismatch")
			}
			if tc.first == tc.last {
				single, err := EncodeMTCACapability(tc.first, tc.entries)
				if err != nil || !bytes.Equal(single, value) {
					t.Fatal("single-log encoding changed")
				}
			}
		})
	}
}
