// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"testing"
)

func FuzzParseSPKI(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x03, 0x06, 0x01, 0x00})
	for _, profile := range profiles() {
		private, err := Generate(profile)
		if err != nil {
			f.Fatal(err)
		}
		public, err := private.PublicKey()
		private.Destroy()
		if err != nil {
			f.Fatal(err)
		}
		spki, err := MarshalSPKI(public)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(spki)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		key, err := ParseSPKI(der)
		if err != nil {
			return
		}
		canonical, err := MarshalSPKI(key)
		if err != nil || !bytes.Equal(canonical, der) {
			t.Fatal("accepted SPKI is not canonical")
		}
	})
}

func FuzzParsePKCS8(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		key, err := ParsePKCS8(der)
		if err != nil {
			return
		}
		defer key.Destroy()
		canonical, err := MarshalPKCS8(key)
		if err != nil {
			t.Fatal("accepted private key cannot be encoded")
		}
		defer clear(canonical)
		parsed, err := ParsePKCS8(canonical)
		if err != nil {
			t.Fatal("accepted private key cannot be read after encoding")
		}
		defer parsed.Destroy()
		firstPublic, err := key.PublicKey()
		if err != nil {
			t.Fatal("accepted private key has no public key")
		}
		secondPublic, err := parsed.PublicKey()
		if err != nil {
			t.Fatal("re-encoded private key has no public key")
		}
		firstBytes, err := firstPublic.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		secondBytes, err := secondPublic.Bytes()
		if err != nil || !bytes.Equal(firstBytes, secondBytes) {
			t.Fatal("re-encoded private key changed its public key")
		}
	})
}
