// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pemutil

import (
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHKeyPEMRoundTrip(t *testing.T) {
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, mode)
		if err != nil {
			t.Fatal(err)
		}
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			t.Fatal(err)
		}
		password := make([]byte, 32)
		if _, err := rand.Read(password); err != nil {
			t.Fatal(err)
		}
		defer clear(password)
		block, err := Serialize(key, WithPassword(password))
		if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			t.Fatalf("encrypted SLH key: %v", err)
		}
		encoded := pem.EncodeToMemory(block)
		parsedValue, err := ParseKey(encoded, WithPassword(password))
		if err != nil {
			t.Fatal(err)
		}
		parsed, ok := parsedValue.(*slhdsa.PrivateKey)
		if !ok || !parsed.Equal(key) {
			t.Fatal("SLH private key changed during encrypted round trip")
		}
		wrong := make([]byte, len(password))
		if _, err := rand.Read(wrong); err != nil {
			t.Fatal(err)
		}
		defer clear(wrong)
		if _, err := ParseKey(encoded, WithPassword(wrong)); err == nil {
			t.Fatal("wrong password opened SLH private key")
		}
		publicBlock, err := Serialize(key.PublicKey())
		if err != nil || publicBlock.Type != "PUBLIC KEY" {
			t.Fatalf("SLH public key: %v", err)
		}
		publicValue, err := ParseKey(pem.EncodeToMemory(publicBlock))
		if err != nil {
			t.Fatal(err)
		}
		public, ok := publicValue.(*slhdsa.PublicKey)
		if !ok || !public.Equal(key.Public()) {
			t.Fatal("SLH public key changed during PEM round trip")
		}
	}
}
