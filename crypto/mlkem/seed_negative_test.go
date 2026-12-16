// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"encoding/asn1"
	"errors"
	"testing"
)

func TestRejectSeedWithMismatchedExpandedOrOuterPublicKey(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			original, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(original.Destroy)
			other, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(other.Destroy)

			expanded, err := other.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			both, err := asn1.Marshal(seedAndExpanded{
				Seed:     original.seed,
				Expanded: expanded,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(both)
			oid, err := profile.OID()
			if err != nil {
				t.Fatal(err)
			}
			mixed, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: both,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(mixed)
			if _, err := ParsePKCS8(mixed); !errors.Is(err, ErrKey) {
				t.Fatalf("different valid expanded key accepted: %v", err)
			}

			seedDER, err := MarshalPKCS8(original)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(seedDER)
			var info privateKeyInfo
			if _, err := asn1.Unmarshal(seedDER, &info); err != nil {
				t.Fatal(err)
			}
			defer clear(info.PrivateKey)
			otherPublic, err := other.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			otherBytes, err := otherPublic.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			info.Version = 1
			info.PublicKey = asn1.BitString{
				Bytes:     otherBytes,
				BitLength: 8 * len(otherBytes),
			}
			wrongPublic, err := asn1.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wrongPublic)
			if _, err := ParsePKCS8(wrongPublic); !errors.Is(err, ErrKey) {
				t.Fatalf("different valid outer public key accepted: %v", err)
			}
		})
	}
}
