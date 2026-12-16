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

func profiles() []Profile {
	return []Profile{MLKEM512, MLKEM768, MLKEM1024}
}

func TestEncapsulationAndWrongKey(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			other, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(other.Destroy)
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, secret, err := Encapsulate(public)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(secret)
			got, err := Decapsulate(key, ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(got)
			if !bytes.Equal(got, secret) {
				t.Fatal("decapsulation did not match")
			}
			wrong, err := Decapsulate(other, ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wrong)
			if bytes.Equal(wrong, secret) {
				t.Fatal("wrong key established the same secret")
			}
			if _, err := Decapsulate(key, ciphertext[:len(ciphertext)-1]); !errors.Is(err, ErrCiphertext) {
				t.Fatalf("short ciphertext: %v", err)
			}
			raw, err := public.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParsePublicKey(profile, raw[:len(raw)-1]); !errors.Is(err, ErrKey) {
				t.Fatalf("short public key: %v", err)
			}
		})
	}
}

func TestSPKIAndPKCS8Formats(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			spki, err := MarshalSPKI(public)
			if err != nil {
				t.Fatal(err)
			}
			parsedPublic, err := ParseSPKI(spki)
			if err != nil || parsedPublic.Profile() != profile {
				t.Fatalf("SPKI roundtrip: %v", err)
			}
			if _, err := ParseSPKI(append(bytes.Clone(spki), 0)); !errors.Is(err, ErrEncoding) {
				t.Fatalf("SPKI suffix: %v", err)
			}
			pkcs8, err := MarshalPKCS8(key)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(pkcs8)
			parsed, err := ParsePKCS8(pkcs8)
			if err != nil || parsed.Profile() != profile {
				t.Fatalf("seed key roundtrip: %v", err)
			}
			t.Cleanup(parsed.Destroy)
			if _, err := ParsePKCS8(append(bytes.Clone(pkcs8), 0)); !errors.Is(err, ErrEncoding) {
				t.Fatalf("PKCS8 suffix: %v", err)
			}
			seed := make([]byte, 64)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}
			defer clear(seed)
			derived, err := DerivePrivateKey(profile, seed)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(derived.Destroy)
			oid, _ := profile.OID()
			seedDER := append([]byte{0x80, 0x40}, seed...)
			defer clear(seedDER)
			seedPKCS8, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: seedDER,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(seedPKCS8)
			fromSeed, err := ParsePKCS8(seedPKCS8)
			if err != nil {
				t.Fatalf("seed import: %v", err)
			}
			t.Cleanup(fromSeed.Destroy)
			comparePublicKeys(t, derived, fromSeed)
			expanded, err := derived.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			bothDER, err := asn1.Marshal(seedAndExpanded{Seed: seed, Expanded: expanded})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(bothDER)
			bothPKCS8, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: bothDER,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(bothPKCS8)
			fromBoth, err := ParsePKCS8(bothPKCS8)
			if err != nil {
				t.Fatalf("both import: %v", err)
			}
			t.Cleanup(fromBoth.Destroy)
			comparePublicKeys(t, derived, fromBoth)
			expanded[0] ^= 1
			badBoth, err := asn1.Marshal(seedAndExpanded{Seed: seed, Expanded: expanded})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(badBoth)
			badPKCS8, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: badBoth,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(badPKCS8)
			if _, err := ParsePKCS8(badPKCS8); !errors.Is(err, ErrKey) {
				t.Fatalf("inconsistent both key: %v", err)
			}
		})
	}
}

func comparePublicKeys(t *testing.T, left, right *PrivateKey) {
	t.Helper()
	a, err := left.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := right.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	ab, err := a.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	bb, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, bb) {
		t.Fatal("public keys do not match")
	}
}

func TestInvalidEncodings(t *testing.T) {
	key, err := Generate(MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := public.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	spkiWithParameters, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{
			Algorithm:  oid512,
			Parameters: asn1.RawValue{Tag: asn1.TagNull},
		},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(spkiWithParameters); !errors.Is(err, ErrEncoding) {
		t.Fatalf("SPKI parameters: %v", err)
	}
	spkiWrongProfile, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: oid768},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(spkiWrongProfile); !errors.Is(err, ErrEncoding) {
		t.Fatalf("SPKI wrong profile length: %v", err)
	}
	expandedKey, err := key.key.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(expandedKey)
	withoutSeed, err := ParseExpandedPrivateKey(MLKEM512, expandedKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(withoutSeed.Destroy)
	pkcs8, err := MarshalPKCS8(withoutSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pkcs8)
	var info privateKeyInfo
	if _, err := asn1.Unmarshal(pkcs8, &info); err != nil {
		t.Fatal(err)
	}
	defer clear(info.PrivateKey)
	info.Algorithm.Parameters = asn1.RawValue{Tag: asn1.TagNull}
	bad, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bad)
	if _, err := ParsePKCS8(bad); !errors.Is(err, ErrEncoding) {
		t.Fatalf("PKCS8 parameters: %v", err)
	}
	info.Algorithm.Parameters = asn1.RawValue{}
	info.Version = 1
	info.PublicKey = asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}
	versionOne, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(versionOne)
	versionOneKey, err := ParsePKCS8(versionOne)
	if err != nil {
		t.Fatalf("version 1 with public key: %v", err)
	}
	t.Cleanup(versionOneKey.Destroy)
	info.PublicKey.Bytes[0] ^= 1
	wrongPublic, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wrongPublic)
	if _, err := ParsePKCS8(wrongPublic); !errors.Is(err, ErrKey) {
		t.Fatalf("wrong outer public key: %v", err)
	}
	info.PublicKey = asn1.BitString{}
	info.Version = 0
	var expanded []byte
	if _, err := asn1.Unmarshal(info.PrivateKey, &expanded); err != nil {
		t.Fatal(err)
	}
	defer clear(expanded)
	expanded[len(expanded)-33] ^= 1 // corrupt stored H(ek)
	info.PrivateKey, err = asn1.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(info.PrivateKey)
	invalidExpanded, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(invalidExpanded)
	if _, err := ParsePKCS8(invalidExpanded); !errors.Is(err, ErrKey) {
		t.Fatalf("invalid expanded hash: %v", err)
	}
}
