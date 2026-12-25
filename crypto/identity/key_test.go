// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestPublicKeyRewrapping(t *testing.T) {
	vectors := keyVectors(t)
	v := vectors[0]
	a := keyParse(t, v.tradDER)
	pss := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	b := keyParse(t, keySPKI(t, pss, nil, v.trad))
	if !a.Equal(b) || a.Digest() != b.Digest() || a.AlgorithmOID() == b.AlgorithmOID() ||
		!bytes.Equal(a.ParametersDER(), asn1.NullBytes) || b.ParametersDER() != nil {
		t.Fatal("RSA wrapping changed material or lost constraints")
	}
	keyOverlap(t, a, b, true)
	for i, size := range []int{32, 48, 64} {
		hash := pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, i + 1},
			Parameters: asn1.NullRawValue,
		}
		p := pssRestrictions{
			Hash: hash,
			MGF: pkix.AlgorithmIdentifier{
				Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8},
				Parameters: asn1.RawValue{FullBytes: keyDER(t, hash)},
			},
			Salt: size,
		}
		params := keyDER(t, p)
		restricted := keyParse(t, keySPKI(t, pss, params, v.trad))
		if !restricted.Equal(a) || !bytes.Equal(restricted.ParametersDER(), params) {
			t.Fatal("PSS constraints lost")
		}
		for _, bad := range []int{-1, 256} {
			p.Salt = bad
			keyReject(t, keySPKI(t, pss, keyDER(t, p), v.trad))
		}
		p.Salt = size
		p.MGF.Parameters = asn1.NullRawValue
		keyReject(t, keySPKI(t, pss, keyDER(t, p), v.trad))
	}
	keyReject(t, keySPKI(t, pss, asn1.NullBytes, v.trad))
	keyReject(t, keySPKI(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, nil, v.trad))
	pair := func(arc int, raw []byte) PublicKey {
		return keyParse(t, keySPKI(t, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, arc}, nil, raw))
	}
	c := pair(37, v.raw)
	alternate := pair(38, v.raw)
	if !c.Equal(alternate) || c.AlgorithmOID() == alternate.AlgorithmOID() {
		t.Fatal("signature operation was confused with pair material")
	}
	d := pair(38, append(bytes.Clone(vectors[1].raw[:1312]), v.trad...))
	fresh := pair(38, vectors[1].raw)
	if c.Equal(d) || !d.Components()[1].Equal(b) || c.Components()[0].Equal(d.Components()[0]) {
		t.Fatal("new companion must change the pair but retain RSA identity")
	}
	keyOverlap(t, c, d, true)
	keyOverlap(t, c, fresh, false)
	keyOverlap(t, b, c, true)
	keyOverlap(t, b, d, true)
	keyOverlap(t, d, fresh, true)
	raw, _ := keyKEM(t, mlkem.MLKEM768)
	kem := pair(55, append(raw, v.trad...))
	keyOverlap(t, c, kem, true)
	keyOverlap(t, b, kem, true)
	rsa, err := x509.ParsePKCS1PublicKey(v.trad)
	if err != nil {
		t.Fatal(err)
	}
	rsa.E = 3
	other, err := x509.MarshalPKIXPublicKey(rsa)
	if err != nil {
		t.Fatal(err)
	}
	changed := keyParse(t, other)
	if changed.Equal(a) {
		t.Fatal("different RSA exponents collapsed")
	}
	keyOverlap(t, changed, c, true)
}

func TestPublicKeySLHProfiles(t *testing.T) {
	seen := map[slhdsa.ParameterSet]PublicKey{}
	for _, p := range slhdsa.Profiles() {
		t.Run(p.String(), func(t *testing.T) {
			oid, err := p.OID()
			if err != nil {
				t.Fatal(err)
			}
			// Public encodings have two fixed-width blocks. Keep these
			// identical across sets of the same width to test separation.
			raw := bytes.Repeat([]byte{0x41}, p.PublicKeySize())
			key := keyParse(t, keySPKI(t, oid, nil, raw))
			for set, previous := range seen {
				if key.Equal(previous) != (set == p.ParameterSet()) {
					t.Fatal("parameter set or signature mode misclassified")
				}
				if key.AlgorithmOID() == previous.AlgorithmOID() {
					t.Fatal("algorithm constraint lost")
				}
			}
			seen[p.ParameterSet()] = key
			keyReject(t, keySPKI(t, oid, nil, raw[1:]))
			keyReject(t, keySPKI(t, oid, asn1.NullBytes, raw))
		})
	}
	if len(seen) != 12 || len(slhdsa.Profiles()) != 24 {
		t.Fatal("incomplete SLH-DSA coverage")
	}
}

func TestPublicKeyMontgomeryAlias(t *testing.T) {
	v := keyVectors(t)[2]
	ed := keyParse(t, v.tradDER)
	point, err := new(edwards25519.Point).SetBytes(v.trad)
	if err != nil {
		t.Fatal(err)
	}
	raw := point.BytesMontgomery()
	oid := asn1.ObjectIdentifier{1, 3, 101, 110}
	x := keyParse(t, keySPKI(t, oid, nil, raw))
	if ed.Equal(x) {
		t.Fatal("different algorithm families collapsed")
	}
	keyOverlap(t, ed, x, true)
	pq, _ := keyKEM(t, mlkem.MLKEM768)
	pairOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 58}
	pair := keyParse(t, keySPKI(t, pairOID, nil, append(bytes.Clone(pq), raw...)))
	keyOverlap(t, ed, pair, true)
	raw[31] |= 0x80
	keyReject(t, keySPKI(t, oid, nil, raw))
	keyReject(t, keySPKI(t, pairOID, nil, append(pq, raw...)))
}

func TestPublicKeyRefusals(t *testing.T) {
	v := keyVectors(t)
	der := v[0].tradDER
	for i := range der {
		keyReject(t, der[:i])
	}
	keyReject(t, append(bytes.Clone(der), 0))
	keyReject(t, make([]byte, maxSPKIBytes+1))
	keyReject(t, keySPKI(t, asn1.ObjectIdentifier{1, 2, 3}, nil, v[0].trad))
	for _, tc := range []struct{ arc, size int }{{110, 32}, {111, 56}, {112, 32}, {113, 57}} {
		oid := asn1.ObjectIdentifier{1, 3, 101, tc.arc}
		keyReject(t, keySPKI(t, oid, nil, make([]byte, tc.size)))
		keyReject(t, keySPKI(t, oid, nil, bytes.Repeat([]byte{0xff}, tc.size)))
	}
	for _, index := range []int{0, 4, 12} {
		var pq keyInfo
		if !keyDecode(v[index].pqDER, &pq) {
			t.Fatal("bad fixture")
		}
		keyReject(t, keySPKI(t, pq.Algorithm.Algorithm, asn1.NullBytes, pq.Bits.Bytes))
		keyReject(t, keySPKI(t, pq.Algorithm.Algorithm, nil, pq.Bits.Bytes[1:]))
	}
	ec := asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	curve := keyDER(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	keyReject(t, keySPKI(t, ec, nil, v[3].trad))
	keyReject(t, keySPKI(t, ec, curve, append([]byte{4}, make([]byte, 64)...)))
	keyReject(t, keySPKI(t, ec, curve, append([]byte{2}, v[3].trad[1:33]...)))
	var info keyInfo
	if !keyDecode(der, &info) {
		t.Fatal("bad RSA fixture")
	}
	keyReject(t, keyDER(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Bits      asn1.BitString
		Extra     int
	}{info.Algorithm, info.Bits, 42}))
	info.Bits.BitLength--
	info.Bits.Bytes[len(info.Bits.Bytes)-1] &= 0xfe
	keyReject(t, keyDER(t, info))
	var zero PublicKey
	if zero.Equal(zero) || zero.Digest() != [32]byte{} {
		t.Fatal("invalid key used as identity")
	}
	valid := keyParse(t, v[3].tradDER)
	if _, err := valid.SharesMaterial(zero); err != ErrPublicKey {
		t.Fatal("silently accepted invalid comparison")
	}
	if _, err := zero.SharesMaterial(valid); err != ErrPublicKey {
		t.Fatal("silently accepted invalid comparison")
	}
}

func TestPublicKeyOwnership(t *testing.T) {
	der := keyVectors(t)[3].tradDER
	saved := bytes.Clone(der)
	key := keyParse(t, der)
	digest := sha256.Sum256(key.Canonical())
	original := keyParse(t, saved)
	clear(der)
	clear(key.RawDER())
	clear(key.ParametersDER())
	clear(key.Canonical())
	if !key.Equal(original) || key.Digest() != digest || !bytes.Equal(key.RawDER(), saved) ||
		!bytes.Equal(key.ParametersDER(), original.ParametersDER()) {
		t.Fatal("public identity is mutable through input or accessors")
	}
}

func TestPublicKeyKEMCanonical(t *testing.T) {
	for _, profile := range []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024} {
		t.Run(string(profile), func(t *testing.T) {
			raw, _ := keyKEM(t, profile)
			oid, err := profile.OID()
			if err != nil {
				t.Fatal(err)
			}
			keyReject(t, keySPKI(t, oid, asn1.NullBytes, raw))
			keyReject(t, keySPKI(t, oid, nil, raw[1:]))
			raw[0], raw[1], raw[2] = 255, 255, 255
			keyReject(t, keySPKI(t, oid, nil, raw))
		})
	}
}

// A bit flip may produce a different valid public key. Require either
// explicit refusal or a stable, nonempty identity after re-parsing.
func TestPublicKeyBoundedMutations(t *testing.T) {
	vectors := keyVectors(t)
	for _, der := range [][]byte{vectors[0].tradDER, vectors[2].tradDER, vectors[3].tradDER,
		vectors[14].tradDER, vectors[0].pqDER} {
		for i := range der {
			mutated := bytes.Clone(der)
			mutated[i] ^= 0x80
			k, err := ParseSPKI(mutated)
			if err != nil {
				if err != ErrPublicKey || k.Canonical() != nil || k.RawDER() != nil {
					t.Fatal("partial result or diagnostic leakage")
				}
				continue
			}
			if !bytes.Equal(mutated, k.RawDER()) || !k.Equal(keyParse(t, k.RawDER())) {
				t.Fatal("unstable mutated public key")
			}
		}
	}
}

func TestPublicKeyRSAStructuralBound(t *testing.T) {
	// Synthetic public INTEGERs exercise only parsing and length accounting.
	encode := func(bits int) []byte {
		t.Helper()
		n := new(big.Int).SetBit(big.NewInt(1), bits-1, 1)
		key := x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n, E: 3})
		return keySPKI(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, nil, key)
	}
	atLimit := encode(MaxRSAModulusBits)
	above := encode(MaxRSAModulusBits + 1)
	if len(atLimit) != maxSPKIBytes || len(above) != maxSPKIBytes+1 {
		t.Fatal("RSA envelope accounting diverges from DER")
	}
	keyParse(t, atLimit)
	keyReject(t, above)
}

func TestIdentityFramingBounds(t *testing.T) {
	if !validFieldSize(0) || !validFieldSize(math.MaxUint32) ||
		validFieldSize(math.MaxUint32+1) || validFieldSize(math.MaxUint64) {
		t.Fatal("field length does not fit the identity framing")
	}
	for _, invalid := range []PublicKey{{}, {canonical: []byte{1}}, {alias: []byte{1}}} {
		if key, err := withAlias(invalid); err != ErrPublicKey || key.Canonical() != nil {
			t.Fatal("incomplete aliased key accepted")
		}
	}
}
