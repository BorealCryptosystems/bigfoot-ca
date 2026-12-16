// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"testing"
)

func TestPKCS8RoundTripDecapsulation(t *testing.T) {
	forms := []string{"seed", "expandedKey", "both"}
	for _, profile := range profiles() {
		for form, name := range forms {
			t.Run(string(profile)+"/"+name, func(t *testing.T) {
				der, err := makeFuzzPKCS8(profile, form, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(der)
				original, err := ParsePKCS8(der)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(original.Destroy)
				exported, err := MarshalPKCS8(original)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(exported)
				reimported, err := ParsePKCS8(exported)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(reimported.Destroy)
				if err := checkDecapsulationRoundTrip(original, reimported, true); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// checkDecapsulationRoundTrip verifies that export and import preserve
// decapsulation. Known good key pairs must also match encapsulation.
func checkDecapsulationRoundTrip(original, reimported *PrivateKey, knownGoodPair bool) error {
	firstPublic, err := original.PublicKey()
	if err != nil {
		return err
	}
	secondPublic, err := reimported.PublicKey()
	if err != nil {
		return err
	}
	firstBytes, err := firstPublic.Bytes()
	if err != nil {
		return err
	}
	secondBytes, err := secondPublic.Bytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		return errors.New("mlkem: public keys differ after PKCS#8 roundtrip")
	}
	ciphertext, expected, err := Encapsulate(firstPublic)
	if err != nil {
		return err
	}
	defer clear(expected)
	firstSecret, err := Decapsulate(original, ciphertext)
	if err != nil {
		return err
	}
	defer clear(firstSecret)
	secondSecret, err := Decapsulate(reimported, ciphertext)
	if err != nil {
		return err
	}
	defer clear(secondSecret)
	if subtle.ConstantTimeCompare(firstSecret, secondSecret) != 1 {
		return errors.New("mlkem: reimport changed decapsulation")
	}
	if knownGoodPair && subtle.ConstantTimeCompare(expected, firstSecret) != 1 {
		return errors.New("mlkem: imported private key disagrees with public key")
	}
	return nil
}
