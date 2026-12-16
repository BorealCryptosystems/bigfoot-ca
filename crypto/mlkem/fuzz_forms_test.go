// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"crypto/sha512"
	"encoding/asn1"
	"testing"
)

// FuzzPKCS8Forms persists only short recipes. Each recipe reconstructs a
// test-only private key in memory. No DER private key is stored in the corpus.
// The first three bytes select profile, RFC 9935 form, and validity case.
func FuzzPKCS8Forms(f *testing.F) {
	f.Fuzz(func(t *testing.T, recipe []byte) {
		if len(recipe) < 3 {
			return
		}
		profile := profiles()[int(recipe[0])%3]
		form := int(recipe[1]) % 3
		variant := int(recipe[2]) % 4
		der, err := makeFuzzPKCS8(profile, form, variant)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(der)
		if variant == 0 && len(recipe) >= 5 {
			der[int(recipe[3])%len(der)] ^= recipe[4] | 1
		}
		key, err := ParsePKCS8(der)
		if variant != 0 {
			if err == nil {
				key.Destroy()
				t.Fatal("invalid RFC 9935 form was accepted")
			}
			return
		}
		if err != nil {
			if len(recipe) < 5 {
				t.Fatal("valid RFC 9935 form was rejected")
			}
			return
		}
		defer key.Destroy()
		encoded, err := MarshalPKCS8(key)
		if err != nil {
			t.Fatal("accepted key could not be exported")
		}
		defer clear(encoded)
		again, err := ParsePKCS8(encoded)
		if err != nil {
			t.Fatal("exported key could not be imported")
		}
		defer again.Destroy()
		firstPublic, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		secondPublic, err := again.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		firstBytes, err := firstPublic.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		secondBytes, err := secondPublic.Bytes()
		if err != nil || !bytes.Equal(firstBytes, secondBytes) {
			t.Fatal("RFC 9935 re-export changed the key")
		}
		if err := checkDecapsulationRoundTrip(key, again, true); err != nil {
			t.Fatal(err)
		}
	})
}

func makeFuzzPKCS8(profile Profile, form, variant int) ([]byte, error) {
	// This public label creates reproducible, non-operational test material.
	seed := sha512.Sum512([]byte("bigfoot-ca K02 RFC9935 fuzz v1 " + string(profile)))
	defer clear(seed[:])
	key, err := DerivePrivateKey(profile, seed[:])
	if err != nil {
		return nil, err
	}
	defer key.Destroy()
	expanded, err := key.key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	defer clear(expanded)
	var choice []byte
	switch form {
	case 0:
		choice = make([]byte, 66)
		choice[0] = 0x80
		choice[1] = 64
		copy(choice[2:], seed[:])
		if variant == 3 {
			choice[0] = 0x81
		}
	case 1:
		if variant == 3 {
			expanded[len(expanded)-33] ^= 1
		}
		choice, err = asn1.Marshal(expanded)
	case 2:
		if variant == 3 {
			seed[0] ^= 1
		}
		choice, err = asn1.Marshal(seedAndExpanded{
			Seed:     seed[:],
			Expanded: expanded,
		})
	}
	if err != nil {
		return nil, err
	}
	defer clear(choice)
	oid, err := profile.OID()
	if err != nil {
		return nil, err
	}
	if variant == 2 {
		oid = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	}
	der, err := asn1.Marshal(privateKeyInfo{
		Algorithm:  algorithmIdentifier{Algorithm: oid},
		PrivateKey: choice,
	})
	if err != nil {
		return nil, err
	}
	if variant == 1 {
		invalid := make([]byte, len(der)+1)
		copy(invalid, der)
		clear(der)
		der = invalid
	}
	return der, nil
}
