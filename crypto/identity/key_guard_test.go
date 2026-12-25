// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"filippo.io/edwards25519"
)

func TestKeyGuardMaterial(t *testing.T) {
	v := keyVectors(t)
	a := keyParse(t, v[0].tradDER)
	pub, err := x509.ParsePKCS1PublicKey(v[0].trad)
	if err != nil {
		t.Fatal(err)
	}
	pub.E = 3
	raw, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	b := keyParse(t, raw)
	ed := keyParse(t, v[2].tradDER)
	point, err := new(edwards25519.Point).SetBytes(v[2].trad)
	if err != nil {
		t.Fatal(err)
	}
	x := keyParse(t, keySPKI(t, asn1.ObjectIdentifier{1, 3, 101, 110}, nil, point.BytesMontgomery()))
	ec := keyParse(t, v[3].tradDER)
	pair := keyParse(t, keySPKI(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 37}, nil, v[0].raw))
	for _, test := range [][2]PublicKey{{a, b}, {ed, x}, {pair.Components()[1], b}} {
		left, right := test[0], test[1]
		if left.Equal(right) || !bytes.Equal(left.GuardMaterial(), right.GuardMaterial()) {
			t.Fatal("shared material must retain separate identities")
		}
		clear(left.GuardMaterial())
		if !bytes.Equal(left.GuardMaterial(), right.GuardMaterial()) {
			t.Fatal("mutable guard")
		}
	}
	if !bytes.Equal(ec.GuardMaterial(), ec.Canonical()) || !bytes.Equal(pair.GuardMaterial(), pair.Canonical()) ||
		(PublicKey{}).GuardMaterial() != nil || bytes.Equal(a.GuardMaterial(), ed.GuardMaterial()) {
		t.Fatal("unexpected default guard")
	}
}
