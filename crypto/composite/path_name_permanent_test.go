// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"testing"
)

func TestPermanentIdentifierPathNames(t *testing.T) {
	// DER for otherName id-on-permanentIdentifier with explicit UTF8String.
	// Independent literal, not produced by the planner under test.
	good := []byte{
		0x30, 0x1e, 0xa0, 0x1c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x03,
		0xa0, 0x10, 0x30, 0x0e, 0x0c, 0x0c,
		'd', 'e', 'v', 'i', 'c', 'e', '-', '1', '2', '3', '4', '5',
	}
	names, err := readPathNames(good, testDERLimits)
	if err != nil || len(names) != 1 || names[0].tag != 0xa0 {
		t.Fatalf("permanent identity refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		changed []byte
	}{
		{"unknown-oid", bytes.Replace(good, []byte{8, 3}, []byte{8, 4}, 1)},
		{"not-utf8", bytes.Replace(good, []byte{0x0c, 0x0c}, []byte{0x13, 0x0c}, 1)},
		{"invalid-utf8", bytes.Replace(good, []byte("device"), []byte{0xff, 'e', 'v', 'i', 'c', 'e'}, 1)},
		{"trailing", append(bytes.Clone(good), 0)},
		{"empty", []byte{0x30, 0x12, 0xa0, 0x10, 0x06, 0x08, 0x2b, 6, 1, 5, 5, 7, 8, 3, 0xa0, 4, 0x30, 2, 0x0c, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readPathNames(tc.changed, testDERLimits); err == nil {
				t.Fatal("unsupported or malformed permanent identifier accepted")
			}
		})
	}
	// No implementation of otherName constraints is claimed. Reject an issuer
	// that attempts to constrain this unsupported name form rather than ignore it.
	constraint := wrapDER(0x30, wrapDER(0xa0, wrapDER(0x30, good[2:])))
	if _, err := readPathNameConstraints(constraint, testDERLimits); err == nil {
		t.Fatal("unsupported permanent-identifier name constraint accepted")
	}
}
