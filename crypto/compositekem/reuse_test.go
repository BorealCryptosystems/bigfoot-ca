// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"filippo.io/edwards25519"
)

func TestComponentIdentity(t *testing.T) {
	key, err := Generate(MLKEM768RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := x509.ParsePKCS1PublicKey(pub.traditional)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey.E = 3
	second, err := Generate(MLKEM768RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Destroy()
	other, err := second.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if pub.SharesComponent(other) {
		t.Fatal("fresh pairs share a component")
	}
	changed := *other
	changed.traditional = x509.MarshalPKCS1PublicKey(rsaKey)
	if !pub.SharesComponent(&changed) {
		t.Fatal("RSA modulus reuse missed")
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := new(edwards25519.Point).SetBytes(ed)
	if err != nil {
		t.Fatal(err)
	}
	x, err := Generate(MLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Destroy()
	xPub, err := x.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	converted := *xPub
	converted.traditional = point.BytesMontgomery()
	if !converted.ContainsPublicKey(ed) || xPub.ContainsPublicKey(ed) {
		t.Fatal("Ed25519 component check")
	}
}
