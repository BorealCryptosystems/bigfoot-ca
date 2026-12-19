// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestEncodedBaseURIPath(t *testing.T) {
	const base = "https://ldp.example.test/mtc%2Dproof"
	parsed, err := ParseBaseURI(base, 256)
	if err != nil || parsed.Path != "/mtc-proof" ||
		parsed.EscapedPath() != "/mtc%2Dproof" {
		t.Fatalf("valid RFC 3986 path rejected: %v", err)
	}
	request, err := RequestURL(base, 256, merkle.Interval{
		Start: 0, End: 1,
	})
	if err != nil || request.String() != base+"?st=0&ed=1" {
		t.Fatalf("encoded LDP path changed in request: %v", err)
	}
	for _, invalid := range []string{
		"https://ldp.example.test/a/%2E%2E/b",
		"https://ldp.example.test/a%5Cb",
		"https://ldp.example.test/a%2F%2Fb",
	} {
		if _, err := ParseBaseURI(invalid, 256); err == nil {
			t.Fatalf("ambiguous encoded path accepted: %q", invalid)
		}
	}
}
