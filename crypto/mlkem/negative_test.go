// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestRejectExpandedKeyWithMismatchedPrivateComponent(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			expanded, err := key.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			scheme, err := profile.scheme()
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(expanded)-64; i++ {
				expanded[i] ^= 1
				candidate, err := scheme.UnmarshalBinaryPrivateKey(expanded)
				if err == nil {
					canonical, marshalErr := candidate.MarshalBinary()
					if marshalErr == nil && subtle.ConstantTimeCompare(canonical, expanded) == 1 {
						ciphertext, expected, encapsulateErr := scheme.Encapsulate(candidate.Public())
						if encapsulateErr == nil {
							actual, decapsulateErr := scheme.Decapsulate(candidate, ciphertext)
							if decapsulateErr == nil && subtle.ConstantTimeCompare(expected, actual) != 1 {
								clear(actual)
								clear(expected)
								clear(canonical)
								if _, err := ParseExpandedPrivateKey(profile, expanded); !errors.Is(err, ErrKey) {
									t.Fatalf("mismatched expanded key: %v", err)
								}
								return
							}
							clear(actual)
							clear(expected)
						}
					}
					clear(canonical)
				}
				expanded[i] ^= 1
			}
			t.Fatal("did not construct a canonical expanded key with mismatched components")
		})
	}
}

func TestRejectNoncanonicalExpandedAndPublicKeys(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			expanded, err := key.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			// The first 12-bit coefficient is outside [0, 3329). CIRCL's
			// unpacking normalizes it; the API must reject that mutation.
			expanded[0] = 0xff
			expanded[1] |= 0x0f
			if _, err := ParseExpandedPrivateKey(profile, expanded); !errors.Is(err, ErrKey) {
				t.Fatalf("noncanonical expanded key: %v", err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := public.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			raw[0] = 0xff
			raw[1] |= 0x0f
			if _, err := ParsePublicKey(profile, raw); !errors.Is(err, ErrKey) {
				t.Fatalf("noncanonical public key: %v", err)
			}
		})
	}
}

func TestRejectMalformedPKCS8Choices(t *testing.T) {
	key, err := Generate(MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	pkcs8, err := MarshalPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pkcs8)
	var info privateKeyInfo
	if _, err := asn1.Unmarshal(pkcs8, &info); err != nil {
		t.Fatal(err)
	}
	defer clear(info.PrivateKey)
	check := func(name string, expected error) {
		t.Helper()
		der, err := asn1.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(der)
		if _, err := ParsePKCS8(der); !errors.Is(err, expected) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	original := info.PrivateKey
	info.Version = 2
	check("version", ErrEncoding)
	info.Version = 0
	info.Attributes = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x31, 0x00}}
	check("attributes", ErrEncoding)
	info.Attributes = asn1.RawValue{}
	info.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	check("unknown OID", ErrProfile)
	info.Algorithm.Algorithm = oid512
	seed := make([]byte, 64)
	info.PrivateKey = append([]byte{0x80, 0x3f}, seed[:63]...)
	check("short seed", ErrEncoding)
	info.PrivateKey = append([]byte{0x81, 0x40}, seed...)
	check("wrong seed tag", ErrEncoding)
	expanded, err := key.key.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(expanded)
	both, err := asn1.Marshal(seedAndExpanded{Seed: key.seed, Expanded: expanded})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(both)
	info.PrivateKey = both[:len(both)-1]
	check("truncated both form", ErrEncoding)
	info.PrivateKey = original
	clear(seed)
}

func TestRejectMalformedSPKIFields(t *testing.T) {
	key, err := Generate(MLKEM512)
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
	var info subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		t.Fatal(err)
	}
	info.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	unknown, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(unknown); !errors.Is(err, ErrProfile) {
		t.Fatalf("unknown OID: %v", err)
	}
	info.Algorithm.Algorithm = oid512
	info.PublicKey.BitLength--
	unusedBit, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(unusedBit); !errors.Is(err, ErrEncoding) {
		t.Fatalf("unused BIT STRING bit: %v", err)
	}
}

func TestRejectInconsistentBothSeed(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			seed := make([]byte, 64)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}
			defer clear(seed)
			key, err := DerivePrivateKey(profile, seed)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(key.Destroy)
			expanded, err := key.key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(expanded)
			seed[0] ^= 1
			choice, err := asn1.Marshal(seedAndExpanded{Seed: seed, Expanded: expanded})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(choice)
			oid, _ := profile.OID()
			der, err := asn1.Marshal(privateKeyInfo{
				Algorithm:  algorithmIdentifier{Algorithm: oid},
				PrivateKey: choice,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(der)
			if _, err := ParsePKCS8(der); !errors.Is(err, ErrKey) {
				t.Fatalf("mutated seed: %v", err)
			}
		})
	}
}

func TestRejectBoundariesAndNilKeys(t *testing.T) {
	if _, err := Generate("invalid"); !errors.Is(err, ErrProfile) {
		t.Fatalf("profile: %v", err)
	}
	if _, err := ParseSPKI(make([]byte, 1568+65)); !errors.Is(err, ErrEncoding) {
		t.Fatalf("oversize SPKI: %v", err)
	}
	if _, err := ParsePKCS8(make([]byte, 3168+64+1568+201)); !errors.Is(err, ErrEncoding) {
		t.Fatalf("oversize PKCS#8: %v", err)
	}
	if _, err := ParseExpandedPrivateKey(MLKEM512, make([]byte, 1)); !errors.Is(err, ErrKey) {
		t.Fatalf("short expanded key: %v", err)
	}
	if _, err := DerivePrivateKey(MLKEM512, make([]byte, 63)); !errors.Is(err, ErrKey) {
		t.Fatalf("short seed: %v", err)
	}
	var public *PublicKey
	if _, err := public.Bytes(); !errors.Is(err, ErrKey) {
		t.Fatalf("nil public key: %v", err)
	}
	var zeroPublic PublicKey
	if _, err := zeroPublic.Bytes(); !errors.Is(err, ErrKey) {
		t.Fatalf("zero public key: %v", err)
	}
	if _, _, err := Encapsulate(public); !errors.Is(err, ErrKey) {
		t.Fatalf("nil encapsulation key: %v", err)
	}
	var private *PrivateKey
	private.Destroy()
	if _, err := private.PublicKey(); !errors.Is(err, ErrKey) {
		t.Fatalf("nil private key: %v", err)
	}
	if _, err := MarshalPKCS8(private); !errors.Is(err, ErrKey) {
		t.Fatalf("nil private export: %v", err)
	}
	var zeroPrivate PrivateKey
	zeroPrivate.Destroy()
	if _, err := zeroPrivate.PublicKey(); !errors.Is(err, ErrKey) {
		t.Fatalf("zero private key: %v", err)
	}
	if _, err := Decapsulate(private, nil); !errors.Is(err, ErrKey) {
		t.Fatalf("nil decapsulation key: %v", err)
	}
}
