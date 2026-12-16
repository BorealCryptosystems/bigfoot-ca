// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	stdmlkem "crypto/mlkem"
	"crypto/rand"
	"testing"
)

func TestGoStandardLibraryInterop(t *testing.T) {
	for _, profile := range []Profile{MLKEM768, MLKEM1024} {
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
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := public.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			var stdPublic []byte
			var stdDecapsulate func([]byte) ([]byte, error)
			var stdEncapsulate func() ([]byte, []byte)
			switch profile {
			case MLKEM768:
				stdKey, err := stdmlkem.NewDecapsulationKey768(seed)
				if err != nil {
					t.Fatal(err)
				}
				stdPublic = stdKey.EncapsulationKey().Bytes()
				stdDecapsulate = stdKey.Decapsulate
				stdEncapsulate = stdKey.EncapsulationKey().Encapsulate
			case MLKEM1024:
				stdKey, err := stdmlkem.NewDecapsulationKey1024(seed)
				if err != nil {
					t.Fatal(err)
				}
				stdPublic = stdKey.EncapsulationKey().Bytes()
				stdDecapsulate = stdKey.Decapsulate
				stdEncapsulate = stdKey.EncapsulationKey().Encapsulate
			}
			if !bytes.Equal(raw, stdPublic) {
				t.Fatal("CIRCL and Go derived different public keys")
			}
			ct, secret, err := Encapsulate(public)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(secret)
			stdSecret, err := stdDecapsulate(ct)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(stdSecret)
			if !bytes.Equal(secret, stdSecret) {
				t.Fatal("Go could not decapsulate CIRCL ciphertext")
			}
			stdSecret, stdCT := stdEncapsulate()
			defer clear(stdSecret)
			got, err := Decapsulate(key, stdCT)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(got)
			if !bytes.Equal(got, stdSecret) {
				t.Fatal("CIRCL could not decapsulate Go ciphertext")
			}
		})
	}
}
