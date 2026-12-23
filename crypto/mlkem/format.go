// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"bytes"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

// ErrEncoding reports a noncanonical or unsupported RFC 9935 key encoding.
var ErrEncoding = errors.New("mlkem: invalid RFC 9935 DER encoding")

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

type privateKeyInfo struct {
	Version    int
	Algorithm  algorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

type seedAndExpanded struct {
	Seed     []byte
	Expanded []byte
}

var (
	oid512  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	oid768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oid1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

// OID returns a distinct RFC 9935 object identifier for the parameter set.
// Unknown parameter sets return ErrProfile.
func (profile Profile) OID() (asn1.ObjectIdentifier, error) {
	switch profile {
	case MLKEM512:
		return append(asn1.ObjectIdentifier(nil), oid512...), nil
	case MLKEM768:
		return append(asn1.ObjectIdentifier(nil), oid768...), nil
	case MLKEM1024:
		return append(asn1.ObjectIdentifier(nil), oid1024...), nil
	default:
		if profile.IsComposite() {
			return compositekem.Profile(profile).OID()
		}
		return nil, ErrProfile
	}
}

// ProfileByOID resolves a recognized subject algorithm independently of
// provider availability. It does not validate the encoded key.
func ProfileByOID(oid asn1.ObjectIdentifier) (Profile, error) {
	switch {
	case oid.Equal(oid512):
		return MLKEM512, nil
	case oid.Equal(oid768):
		return MLKEM768, nil
	case oid.Equal(oid1024):
		return MLKEM1024, nil
	default:
		if p, err := compositekem.ProfileByOID(oid); err == nil {
			return Profile(p), nil
		}
		return "", ErrProfile
	}
}

// MarshalSPKI encodes the exact raw public key in a BIT STRING with absent
// AlgorithmIdentifier parameters, as required by RFC 9935.
func MarshalSPKI(key *PublicKey) ([]byte, error) {
	if key == nil {
		return nil, ErrKey
	}
	raw, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	oid, err := key.profile.OID()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
}

// ParseSPKI accepts only one known OID, absent parameters, a canonical DER
// envelope, and the exact raw public-key length for its parameter set.
func ParseSPKI(der []byte) (*PublicKey, error) {
	// Includes the bounded composite RSA component and the SPKI envelope.
	if len(der) == 0 || len(der) > 2048+64 {
		return nil, ErrEncoding
	}
	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, ErrEncoding
	}
	canonical, err := asn1.Marshal(info)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	if profile.IsComposite() {
		if info.PublicKey.BitLength != len(info.PublicKey.Bytes)*8 {
			return nil, ErrEncoding
		}
		return ParsePublicKey(profile, info.PublicKey.Bytes)
	}
	scheme, _ := profile.scheme()
	if info.PublicKey.BitLength != scheme.PublicKeySize()*8 ||
		len(info.PublicKey.Bytes) != scheme.PublicKeySize() {
		return nil, ErrEncoding
	}
	return ParsePublicKey(profile, info.PublicKey.Bytes)
}

// MarshalPKCS8 writes the RFC 9935 seed form when the key retains a seed,
// and the expandedKey form otherwise. It never writes both. The PKCS#8
// output is unencrypted private material owned by the caller.
func MarshalPKCS8(key *PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, ErrKey
	}
	key.mu.RLock()
	defer key.mu.RUnlock()
	if key.combined != nil {
		return compositekem.MarshalPKCS8(key.combined)
	}
	if key.key == nil {
		return nil, ErrKey
	}
	scheme, err := key.profile.scheme()
	if err != nil {
		return nil, err
	}
	oid, err := key.profile.OID()
	if err != nil {
		return nil, err
	}
	var inner []byte
	if key.seed != nil {
		if len(key.seed) != scheme.SeedSize() {
			return nil, ErrKey
		}
		inner = make([]byte, 2+len(key.seed))
		inner[0] = 0x80
		inner[1] = byte(len(key.seed))
		copy(inner[2:], key.seed)
	} else {
		expanded, err := key.key.MarshalBinary()
		if err != nil {
			return nil, ErrKey
		}
		defer clear(expanded)
		inner, err = asn1.Marshal(expanded)
		if err != nil {
			return nil, ErrEncoding
		}
	}
	defer clear(inner)
	return asn1.Marshal(privateKeyInfo{
		Version:    0,
		Algorithm:  algorithmIdentifier{Algorithm: oid},
		PrivateKey: inner,
	})
}

// ParsePKCS8 imports seed, expandedKey, and both private-key forms from
// RFC 9935. It validates key consistency, exact sizes, canonical DER, and
// an optional outer public key before returning an expanded key. It retains
// its own seed copy when the imported form contains one.
func ParsePKCS8(der []byte) (*PrivateKey, error) {
	// Both private encodings are bounded, including optional public bits.
	if len(der) == 0 || len(der) > 3072+2048+64 {
		return nil, ErrEncoding
	}
	var info privateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	defer clear(info.PrivateKey)
	if err != nil || len(rest) != 0 || len(info.Attributes.FullBytes) != 0 {
		return nil, ErrEncoding
	}
	if info.Version != 0 && info.Version != 1 {
		return nil, ErrEncoding
	}
	if info.Version == 0 && info.PublicKey.Bytes != nil {
		return nil, ErrEncoding
	}
	if info.Version == 1 && info.PublicKey.Bytes == nil {
		return nil, ErrEncoding
	}
	if len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, ErrEncoding
	}
	canonical, err := asn1.Marshal(info)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	if profile.IsComposite() {
		k, err := compositekem.ParsePKCS8(der)
		if err != nil {
			return nil, ErrEncoding
		}
		return &PrivateKey{profile: profile, combined: k}, nil
	}
	key, err := parsePrivateChoice(profile, info.PrivateKey)
	if err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			key.Destroy()
		}
	}()
	if info.PublicKey.Bytes != nil {
		public, err := key.PublicKey()
		if err != nil {
			return nil, err
		}
		raw, err := public.Bytes()
		if err != nil {
			return nil, err
		}
		if info.PublicKey.BitLength != len(raw)*8 ||
			subtle.ConstantTimeCompare(info.PublicKey.Bytes, raw) != 1 {
			return nil, ErrKey
		}
	}
	accepted = true
	return key, nil
}

func parsePrivateChoice(profile Profile, der []byte) (*PrivateKey, error) {
	var choice asn1.RawValue
	rest, err := asn1.Unmarshal(der, &choice)
	if err != nil || len(rest) != 0 {
		return nil, ErrEncoding
	}
	scheme, _ := profile.scheme()
	switch {
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == 0 && !choice.IsCompound:
		if len(choice.Bytes) != scheme.SeedSize() ||
			len(der) != len(choice.Bytes)+2 || der[0] != 0x80 ||
			der[1] != byte(scheme.SeedSize()) {
			return nil, ErrEncoding
		}
		return DerivePrivateKey(profile, choice.Bytes)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString:
		var expanded []byte
		defer func() { clear(expanded) }()
		if _, err := asn1.Unmarshal(der, &expanded); err != nil {
			return nil, ErrEncoding
		}
		canonical, err := asn1.Marshal(expanded)
		defer clear(canonical)
		if err != nil || !bytes.Equal(canonical, der) {
			return nil, ErrEncoding
		}
		return ParseExpandedPrivateKey(profile, expanded)
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence:
		var both seedAndExpanded
		defer func() {
			clear(both.Seed)
			clear(both.Expanded)
		}()
		if _, err := asn1.Unmarshal(der, &both); err != nil {
			return nil, ErrEncoding
		}
		canonical, err := asn1.Marshal(both)
		defer clear(canonical)
		if err != nil || !bytes.Equal(canonical, der) {
			return nil, ErrEncoding
		}
		if len(both.Seed) != scheme.SeedSize() ||
			len(both.Expanded) != scheme.PrivateKeySize() {
			return nil, ErrEncoding
		}
		key, err := DerivePrivateKey(profile, both.Seed)
		if err != nil {
			return nil, err
		}
		regenerated, err := key.key.MarshalBinary()
		if err != nil {
			key.Destroy()
			return nil, ErrKey
		}
		defer clear(regenerated)
		if subtle.ConstantTimeCompare(regenerated, both.Expanded) != 1 {
			key.Destroy()
			return nil, ErrKey
		}
		return key, nil
	default:
		return nil, ErrEncoding
	}
}
