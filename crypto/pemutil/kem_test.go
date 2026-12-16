// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pemutil

import (
	"bytes"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func TestMLKEMEncryptedPKCS8RoundTrip(t *testing.T) {
	for _, profile := range []mlkem.Profile{
		mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024,
	} {
		t.Run(string(profile), func(t *testing.T) {
			key, err := mlkem.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			password := []byte("test-only-password")
			block, err := Serialize(key, WithPassword(password))
			if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
				t.Fatalf("encrypted export: %v", err)
			}
			opened, err := Parse(pem.EncodeToMemory(block), WithPassword(password))
			if err != nil {
				t.Fatal(err)
			}
			restored, ok := opened.(*mlkem.PrivateKey)
			if !ok {
				t.Fatalf("unexpected key type %T", opened)
			}
			defer restored.Destroy()
			original, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := restored.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			a, _ := mlkem.MarshalSPKI(original)
			b, _ := mlkem.MarshalSPKI(parsed)
			if !bytes.Equal(a, b) {
				t.Fatal("private key changed during encrypted round-trip")
			}
			if _, err := Parse(pem.EncodeToMemory(block),
				WithPassword([]byte("wrong-password"))); err == nil {
				t.Fatal("wrong password was accepted")
			}
		})
	}
}
