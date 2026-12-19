// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestRequestRangeCanonicalBoundaries(t *testing.T) {
	for _, input := range []string{
		"st=0&ed=1",
		"ed=1&st=0",
		"st=0&ed=281474976710655",
	} {
		_, err := ParseRequestRange(input)
		if err != nil {
			t.Fatalf("canonical range rejected: %q: %v", input, err)
		}
	}

	for _, input := range []string{
		"st=0", "st=0&ed=1&ed=2", "st=0&st=0", "st=00&ed=1",
		"st=%30&ed=1", "st=+0&ed=1", "st=0&ed=0", "st=1&ed=4",
		"st=0&ed=1&x=1", "st=0&ed=1#fragment",
		"st=0&ed=281474976710656",
	} {
		if _, err := ParseRequestRange(input); err == nil {
			t.Fatalf("noncanonical range accepted: %q", input)
		}
	}
}

func TestRequestURLRejectsInvalidRangeAndBase(t *testing.T) {
	const base = "https://ldp.example.test/proofs"
	request, err := RequestURL(base, 256, merkle.Interval{Start: 0, End: 1})
	if err != nil || request.String() != base+"?st=0&ed=1" {
		t.Fatalf("canonical request = %v, %v", request, err)
	}
	for _, interval := range []merkle.Interval{
		{Start: 0, End: 0},
		{Start: 1, End: 4},
		{Start: 0, End: 1 << 48},
	} {
		if _, err := RequestURL(base, 256, interval); err == nil {
			t.Fatalf("invalid interval accepted: %+v", interval)
		}
	}
	if _, err := RequestURL("https://ldp.example.test/a/../b", 256,
		merkle.Interval{Start: 0, End: 1}); err == nil {
		t.Fatal("traversing base URI accepted")
	}
}
