// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import "testing"

func TestParseSLHProofV1RevokeApplication(t *testing.T) {
	good, err := parseSLHProofV1RevokeApplication([]byte(
		`{"serial":"0x10","reasonCode":1,"reason":"test","passive":true}`), 768<<10)
	if err != nil || good.Serial != "16" || !good.Passive || good.ReasonCode != 1 {
		t.Fatalf("valid v1 revoke request rejected: %+v, %v", good, err)
	}
	for _, test := range []struct {
		name string
		raw  string
	}{
		{"missing serial", `{"passive":true}`},
		{"invalid serial", `{"serial":"not-hex","passive":true}`},
		{"active revoke", `{"serial":"16","passive":false}`},
		{"reason out of bounds", `{"serial":"16","reasonCode":11,"passive":true}`},
		{"unknown field", `{"serial":"16","passive":true,"admin":true}`},
		{"trailing JSON", `{"serial":"16","passive":true}{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseSLHProofV1RevokeApplication([]byte(test.raw), 768<<10); err == nil {
				t.Fatal("invalid v1 revoke request accepted")
			}
		})
	}
	if _, err := parseSLHProofV1RevokeApplication([]byte(
		`{"serial":"0x10","passive":true}`), 1); err == nil {
		t.Fatal("request beyond configured limit was accepted")
	}
}
