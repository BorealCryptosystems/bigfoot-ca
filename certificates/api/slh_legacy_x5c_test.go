// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"testing"
)

func TestLegacyX5CHeaderPresent(t *testing.T) {
	makeToken := func(header string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".payload.signature"
	}
	for _, test := range []struct {
		name  string
		token string
		want  bool
	}{
		{"X5C header", makeToken(`{"alg":"EdDSA","x5cInsecure":[]}`), true},
		{"JWK header", makeToken(`{"alg":"EdDSA","kid":"test"}`), false},
		{"quoted string", makeToken(`{"kid":"x5cInsecure"}`), false},
		{"malformed", "not-base64.payload.signature", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := legacyX5CHeaderPresent(test.token, int64(len(test.token))); got != test.want {
				t.Fatalf("legacy X5C classification = %t, want %t", got, test.want)
			}
		})
	}
	long := makeToken(`{"alg":"EdDSA","x5cInsecure":[]}`)
	if legacyX5CHeaderPresent(long, 1) {
		t.Fatal("header beyond configured limit was selected")
	}
}
