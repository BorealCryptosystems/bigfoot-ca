// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"testing"
)

func TestParsedKeysDoNotAliasCallerBuffers(t *testing.T) {
	for _, profile := range profiles() {
		t.Run(string(profile), func(t *testing.T) {
			private, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(private.Destroy)
			public, err := private.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			rawPublic, err := public.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			parsedPublic, err := ParsePublicKey(profile, rawPublic)
			if err != nil {
				t.Fatal(err)
			}
			rawPublic[0] ^= 1
			encodedPublic, err := parsedPublic.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(rawPublic, encodedPublic) {
				t.Fatal("parsed public key aliases caller input")
			}
			pkcs8, err := MarshalPKCS8(private)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(pkcs8)
			before := bytes.Clone(pkcs8)
			defer clear(before)
			parsedPrivate, err := ParsePKCS8(pkcs8)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(parsedPrivate.Destroy)
			if !bytes.Equal(pkcs8, before) {
				t.Fatal("PKCS#8 parsing modified caller input")
			}
			clear(pkcs8)
			parsedPublic, err = parsedPrivate.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			_, sharedSecret, err := Encapsulate(parsedPublic)
			if err != nil {
				t.Fatal(err)
			}
			clear(sharedSecret)
		})
	}
}
