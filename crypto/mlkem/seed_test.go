// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestPKCS8ExportByKeyOrigin(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			generated, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(generated.Destroy)
			if len(generated.seed) != 64 {
				t.Fatal("generated key did not retain a seed")
			}
			seedPKCS8, err := MarshalPKCS8(generated)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(seedPKCS8)
			assertPKCS8Choice(t, seedPKCS8, 0x80)
			fromSeed, err := ParsePKCS8(seedPKCS8)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(fromSeed.Destroy)
			comparePublicKeys(t, generated, fromSeed)
			reexported, err := MarshalPKCS8(fromSeed)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(reexported)
			if !bytes.Equal(reexported, seedPKCS8) {
				t.Fatal("seed import changed the preferred export")
			}

			inputSeed := make([]byte, 64)
			if _, err := rand.Read(inputSeed); err != nil {
				t.Fatal(err)
			}
			defer clear(inputSeed)
			derived, err := DerivePrivateKey(profile, inputSeed)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(derived.Destroy)
			if &derived.seed[0] == &inputSeed[0] {
				t.Fatal("derived key aliases caller seed")
			}
			inputSeed[0] ^= 1
			derivedPKCS8, err := MarshalPKCS8(derived)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(derivedPKCS8)
			assertPKCS8Choice(t, derivedPKCS8, 0x80)
			if derived.seed[0] == inputSeed[0] {
				t.Fatal("caller seed mutation changed derived key")
			}

			expanded, err := generated.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			withoutSeed, err := ParseExpandedPrivateKey(profile, expanded)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(withoutSeed.Destroy)
			expandedPKCS8, err := MarshalPKCS8(withoutSeed)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expandedPKCS8)
			assertPKCS8Choice(t, expandedPKCS8, 0x04)
			fromExpanded, err := ParsePKCS8(expandedPKCS8)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(fromExpanded.Destroy)
			comparePublicKeys(t, generated, fromExpanded)
			if fromExpanded.seed != nil {
				t.Fatal("expanded import invented a seed")
			}

			bothChoice, err := asn1.Marshal(seedAndExpanded{
				Seed:     generated.seed,
				Expanded: expanded,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(bothChoice)
			oid, _ := profile.OID()
			bothPKCS8, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: bothChoice,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(bothPKCS8)
			fromBoth, err := ParsePKCS8(bothPKCS8)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(fromBoth.Destroy)
			comparePublicKeys(t, generated, fromBoth)
			bothExport, err := MarshalPKCS8(fromBoth)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(bothExport)
			if !bytes.Equal(bothExport, seedPKCS8) {
				t.Fatal("both import did not export seed only")
			}
		})
	}
}

func TestDestroyClearsOwnedSeedAndInvalidatesKey(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			ownedSeed := key.seed
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, secret, err := Encapsulate(public)
			if err != nil {
				t.Fatal(err)
			}
			clear(secret)
			key.Destroy()
			key.Destroy()
			if key.seed != nil || key.key != nil {
				t.Fatal("destroyed key retained private references")
			}
			for _, value := range ownedSeed {
				if value != 0 {
					t.Fatal("owned seed buffer was not cleared")
				}
			}
			if _, err := MarshalPKCS8(key); !errors.Is(err, ErrKey) {
				t.Fatalf("export after destruction: %v", err)
			}
			if _, err := Decapsulate(key, ciphertext); !errors.Is(err, ErrKey) {
				t.Fatalf("decapsulation after destruction: %v", err)
			}
			if _, err := key.PublicKey(); !errors.Is(err, ErrKey) {
				t.Fatalf("public key after destruction: %v", err)
			}
		})
	}
}

func assertPKCS8Choice(t *testing.T, der []byte, tag byte) {
	t.Helper()
	var info privateKeyInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		t.Fatal(err)
	}
	defer clear(info.PrivateKey)
	if len(info.PrivateKey) == 0 {
		t.Fatal("missing RFC 9935 private-key choice")
	}
	if info.PrivateKey[0] != tag {
		t.Fatalf("wrong RFC 9935 private-key choice: %x", info.PrivateKey[0])
	}
}
