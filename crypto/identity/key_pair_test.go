// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/dh/x448"
)

func keyDER(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func keySPKI(t *testing.T, oid asn1.ObjectIdentifier, params, raw []byte) []byte {
	t.Helper()
	return keyDER(t, keyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oid,
			Parameters: asn1.RawValue{FullBytes: params},
		},
		Bits: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
}

func keyParse(t *testing.T, der []byte) PublicKey {
	t.Helper()
	key, err := ParseSPKI(der)
	if err != nil || !key.Equal(key) || !bytes.Equal(key.RawDER(), der) {
		t.Fatalf("valid SPKI failed to round-trip: %v", err)
	}
	return key
}

func keyReject(t *testing.T, der []byte) {
	t.Helper()
	key, err := ParseSPKI(der)
	if err != ErrPublicKey || key.Equal(key) || key.RawDER() != nil || key.Canonical() != nil || key.Components() != nil {
		t.Fatalf("expected a fixed error and zero identity, got %v", err)
	}
}

func keyOverlap(t *testing.T, left, right PublicKey, want bool) {
	t.Helper()
	a, errA := left.SharesMaterial(right)
	b, errB := right.SharesMaterial(left)
	if errA != nil || errB != nil || a != want || b != want {
		t.Fatalf("material overlap: got %v/%v (%v/%v), want %v", a, b, errA, errB, want)
	}
}

type keyVector struct {
	name      string
	pqDER     []byte
	tradDER   []byte
	raw       []byte
	trad      []byte
	brainpool bool
}

// Derive standalone SPKIs independently from the RFC 10073 Appendix E
// public data. Test vector order is fixed by the published OIDs.
func keyVectors(t *testing.T) []keyVector {
	t.Helper()
	data, err := os.ReadFile("../composite/testdata/rfc10073-public.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Tests []struct {
			Name string `json:"tcId"`
			Raw  []byte `json:"pk"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Tests) != 18 || len(composite.Profiles()) != 18 {
		t.Fatal("incomplete RFC 10073 corpus")
	}
	out := make([]keyVector, 18)
	for i, v := range vectors.Tests {
		profile, err := composite.ProfileFromName(v.Name)
		if err != nil || int(profile) != 37+i {
			t.Fatalf("unexpected profile %d", i)
		}
		arc, width := 17, 1312
		if i >= 12 {
			arc, width = 19, 2592
		} else if i >= 4 {
			arc, width = 18, 1952
		}
		vec := keyVector{
			name:  v.Name,
			pqDER: keySPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, arc}, nil, v.Raw[:width]),
			raw:   v.Raw,
			trad:  v.Raw[width:],
		}
		curve := func(oid asn1.ObjectIdentifier) []byte {
			return keySPKI(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, keyDER(t, oid), vec.trad)
		}
		switch i {
		case 0, 1, 4, 5, 6, 7, 15, 16:
			vec.tradDER = keySPKI(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, asn1.NullBytes, vec.trad)
		case 2, 11:
			vec.tradDER = keySPKI(t, asn1.ObjectIdentifier{1, 3, 101, 112}, nil, vec.trad)
		case 3, 8:
			vec.tradDER = curve(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
		case 9, 12:
			vec.tradDER = curve(asn1.ObjectIdentifier{1, 3, 132, 0, 34})
		case 10:
			vec.brainpool = true
			vec.tradDER = curve(asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7})
		case 13:
			vec.brainpool = true
			vec.tradDER = curve(asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11})
		case 14:
			vec.tradDER = keySPKI(t, asn1.ObjectIdentifier{1, 3, 101, 113}, nil, vec.trad)
		case 17:
			vec.tradDER = curve(asn1.ObjectIdentifier{1, 3, 132, 0, 35})
		}
		out[i] = vec
	}
	return out
}

func checkKeyPair(t *testing.T, der []byte, vec keyVector) {
	t.Helper()
	if vec.brainpool && !brainpool.Available() {
		keyReject(t, vec.tradDER)
		keyReject(t, der)
		t.Log("Brainpool provider unavailable, both standalone and paired activation refused")
		return
	}
	pair := keyParse(t, der)
	first := keyParse(t, vec.pqDER)
	second := keyParse(t, vec.tradDER)
	parts := pair.Components()
	if len(parts) != 2 || !parts[0].Equal(first) || !parts[1].Equal(second) ||
		pair.Equal(first) || pair.Equal(second) || parts[0].RawDER() != nil || parts[1].RawDER() != nil {
		t.Fatal("pair order, domain separation or standalone identity mismatch")
	}
	keyOverlap(t, pair, first, true)
	keyOverlap(t, pair, second, true)
	keyOverlap(t, first, second, false)
	parts[0] = PublicKey{}
	clear(parts[1].Canonical())
	if !pair.Components()[0].Equal(first) || !pair.Components()[1].Equal(second) {
		t.Fatal("caller mutated pair through an accessor")
	}
}

func TestPublicKeySignaturePairs(t *testing.T) {
	for i, v := range keyVectors(t) {
		t.Run(v.name, func(t *testing.T) {
			oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 37 + i}
			der := keySPKI(t, oid, nil, v.raw)
			checkKeyPair(t, der, v)
			keyReject(t, keySPKI(t, oid, nil, v.raw[:len(v.raw)-1]))
			keyReject(t, keySPKI(t, oid, asn1.NullBytes, v.raw))
			if i == 0 {
				digest := keyParse(t, der).Digest()
				if hex.EncodeToString(digest[:]) != "1a906e28664ff4f93884eae0fcd0fec482df55372f6266f80dd0f85a06d7e1eb" {
					t.Fatal("versioned pair identity changed")
				}
			}
		})
	}
}

func keyKEM(t *testing.T, profile mlkem.Profile) ([]byte, []byte) {
	t.Helper()
	sk, err := mlkem.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	pub, err := sk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	der, err := mlkem.MarshalSPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyParse(t, der)
	return raw, der
}

func TestPublicKeyKEMPairs(t *testing.T) {
	vec := keyVectors(t)
	var sk255, pub255 x25519.Key
	var sk448, pub448 x448.Key
	defer clear(sk255[:])
	defer clear(sk448[:])
	if _, err := rand.Read(sk255[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(sk448[:]); err != nil {
		t.Fatal(err)
	}
	x25519.KeyGen(&pub255, &sk255)
	x448.KeyGen(&pub448, &sk448)
	x255 := keyVector{trad: pub255[:], tradDER: keySPKI(t, asn1.ObjectIdentifier{1, 3, 101, 110}, nil, pub255[:])}
	x448vec := keyVector{trad: pub448[:], tradDER: keySPKI(t, asn1.ObjectIdentifier{1, 3, 101, 111}, nil, pub448[:])}
	traditional := []keyVector{vec[0], vec[4], vec[6], x255, vec[3], vec[9], vec[10], vec[4], vec[9], vec[13], x448vec, vec[17]}
	profiles := compositekem.Profiles()
	if len(profiles) != len(traditional) {
		t.Fatal("incomplete KEM corpus")
	}
	keyKEM(t, mlkem.MLKEM512)
	raw768, der768 := keyKEM(t, mlkem.MLKEM768)
	raw1024, der1024 := keyKEM(t, mlkem.MLKEM1024)
	for i, v := range traditional {
		t.Run(string(profiles[i]), func(t *testing.T) {
			raw := raw768
			v.pqDER = der768
			if i >= 7 {
				raw = raw1024
				v.pqDER = der1024
			}
			v.raw = append(bytes.Clone(raw), v.trad...)
			oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 55 + i}
			der := keySPKI(t, oid, nil, v.raw)
			checkKeyPair(t, der, v)
			keyReject(t, keySPKI(t, oid, nil, v.raw[:len(v.raw)-1]))
			keyReject(t, keySPKI(t, oid, asn1.NullBytes, v.raw))
			// Two coefficients outside the FIPS 203 encoding range.
			v.raw[0], v.raw[1], v.raw[2] = 255, 255, 255
			keyReject(t, keySPKI(t, oid, nil, v.raw))
		})
	}
}
