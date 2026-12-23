// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"testing"
)

func TestCompositeKEMAdapter(t *testing.T) {
	for _, name := range compositekem.Profiles() {
		p := Profile(name)
		t.Run(string(p), func(t *testing.T) {
			if !p.Available() {
				if _, err := Generate(p); err == nil {
					t.Fatal("unavailable profile generated")
				}
				return
			}
			k, err := Generate(p)
			if err != nil {
				t.Fatal(err)
			}
			defer k.Destroy()
			der, err := MarshalPKCS8(k)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(der)
			recovered, err := ParsePKCS8(der)
			if err != nil {
				t.Fatal(err)
			}
			defer recovered.Destroy()
			public, err := k.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			spki, err := MarshalSPKI(public)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseSPKI(spki)
			if err != nil || parsed.Profile() != p {
				t.Fatal("SPKI mismatch")
			}
			ct, want, err := Encapsulate(parsed)
			if err != nil || len(ct) != p.CiphertextSize() {
				t.Fatal("encapsulation failed")
			}
			defer clear(want)
			got, err := Decapsulate(recovered, ct)
			defer clear(got)
			if err != nil || !bytes.Equal(want, got) {
				t.Fatal("shared secret mismatch")
			}
			recovered.Destroy()
			if _, err := Decapsulate(recovered, ct); err == nil {
				t.Fatal("destroyed key accepted")
			}
			if _, err := ParseSPKI(append(spki, 0)); err == nil {
				t.Fatal("trailing data accepted")
			}
		})
	}
}
