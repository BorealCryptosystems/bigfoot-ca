// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"bytes"
	"testing"
)

// Exercise both public and private envelopes. Only public input is seeded.
func FuzzCompositeKEMEnvelope(f *testing.F) {
	f.Add([]byte{0x30, 0})
	key, err := Generate(MLKEM768P256)
	if err != nil {
		f.Fatal(err)
	}
	defer key.Destroy()
	public, err := key.PublicKey()
	if err != nil {
		f.Fatal(err)
	}
	spki, err := MarshalSPKI(public)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(spki)
	f.Add(spki[:len(spki)-1])
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65536 {
			return
		}
		if public, err := ParseSPKI(raw); err == nil {
			der, err := MarshalSPKI(public)
			if err != nil || !bytes.Equal(raw, der) {
				t.Fatal("noncanonical public key")
			}
		}
		if private, err := ParsePKCS8(raw); err == nil {
			defer private.Destroy()
			if _, err := private.PublicKey(); err != nil {
				t.Fatal("unbound private key")
			}
		}
	})
}
