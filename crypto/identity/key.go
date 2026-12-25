// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package identity compares validated public material independently of its
// presentation. An identity never grants permission to use a key.
package identity

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// ErrPublicKey covers unknown, unavailable, malformed and ambiguous public keys.
// Provider errors and untrusted input are never included.
var ErrPublicKey = errors.New("identity: invalid or unsupported public key")

// The largest registered composite signature SPKI (ML-DSA-87 and 4096-bit
// RSA) fits in 4 KiB. Apply this bound before decoding any ASN.1 field.
const maxSPKIBytes = 4096

// MaxRSAModulusBits is the structural ceiling of this SPKI decoder, not a
// grant to use a key of this size. At the limit the shortest RSA envelope
// has 4 bytes of outer framing, 13 for id-RSASSA-PSS without parameters,
// 5 for the BIT STRING, 4 each for the RSA SEQUENCE and INTEGER headers,
// and 3 for the exponent. A positive DER INTEGER reserves one sign bit.
// Actual encodings, provider constraints and policies can lower this bound.
const MaxRSAModulusBits = (maxSPKIBytes-(4+13+5+4+4+3))*8 - 1

type keyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Bits      asn1.BitString
}

// PublicKey is an immutable identity. Its zero value is invalid. The original
// algorithm and its constraints belong to the complete SPKI, never to a
// component extracted from a pair.
type PublicKey struct {
	raw        []byte
	oid        string
	parameters []byte
	canonical  []byte
	alias      []byte
	components []PublicKey
}

// RawDER returns a copy of the original SPKI, or nil for a component.
func (k PublicKey) RawDER() []byte { return bytes.Clone(k.raw) }

// AlgorithmOID returns the original SPKI algorithm, or "" for a component.
func (k PublicKey) AlgorithmOID() string { return k.oid }

// ParametersDER returns a copy of the original DER parameters. Absent
// parameters and unwrapped components return nil. NULL remains explicit.
func (k PublicKey) ParametersDER() []byte { return bytes.Clone(k.parameters) }

// Components returns an independent slice in wire order (post-quantum,
// traditional). A standalone key has no components.
func (k PublicKey) Components() []PublicKey { return slices.Clone(k.components) }

// Canonical returns a copy of the versioned binary identity or nil if invalid.
// Simple keys encode the material algorithm, curve when applicable and key
// bytes. Pairs encode both complete, ordered component identities.
func (k PublicKey) Canonical() []byte { return bytes.Clone(k.canonical) }

// GuardMaterial returns owned bytes for a role-separation or compromise
// index. A shared RSA modulus or 25519 Montgomery coordinate has one guard
// even when canonical keys differ. Index the pair and each component
// separately, and compare the full guard bytes on a digest match. This is
// not a substitute for Equal or for the original SPKI restrictions.
// An invalid identity returns nil.
func (k PublicKey) GuardMaterial() []byte {
	if len(k.alias) != 0 {
		return bytes.Clone(k.alias)
	}
	return k.Canonical()
}

// Digest is a lookup hint only. Always compare full identities on a hit.
// The invalid zero value returns the zero digest.
func (k PublicKey) Digest() [sha256.Size]byte {
	if len(k.canonical) == 0 {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(k.canonical)
}

// Equal compares complete material, independently of the SPKI restrictions.
// Two invalid identities never compare equal.
func (k PublicKey) Equal(other PublicKey) bool {
	return len(k.canonical) > 0 && bytes.Equal(k.canonical, other.canonical)
}

// SharesMaterial compares every standalone key or pair component on one
// side with every such key on the other. It reports a conflict for equal
// canonical material, a shared RSA modulus even with different exponents,
// or the same Montgomery u-coordinate for Ed25519 and X25519 keys. The
// comparison is symmetric. An invalid identity returns ErrPublicKey and
// must block activation.
//
// Ed448 and X448 are compared within their respective families only. No
// cross-family alias check is available for them. A false result establishes
// only the absence of the public matches listed above. It cannot establish
// independent key generation, private-key provenance or possession.
func (k PublicKey) SharesMaterial(other PublicKey) (bool, error) {
	if len(k.canonical) == 0 || len(other.canonical) == 0 {
		return false, ErrPublicKey
	}
	for _, a := range k.leaves() {
		for _, b := range other.leaves() {
			if a.Equal(b) || len(a.alias) > 0 && bytes.Equal(a.alias, b.alias) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (k PublicKey) leaves() []PublicKey {
	if len(k.components) > 0 {
		return k.components
	}
	return []PublicKey{k}
}

func single(algorithm string, curve, raw []byte) PublicKey {
	return PublicKey{canonical: tuple("bigfoot/key/v1", []byte(algorithm), curve, raw)}
}

// ParseSPKI accepts one canonical DER SubjectPublicKeyInfo of at most 4096
// bytes. The caller still checks algorithm policy, usage and possession.
// Invalid input returns the zero identity and ErrPublicKey.
func ParseSPKI(der []byte) (PublicKey, error) {
	var info keyInfo
	if len(der) == 0 || len(der) > maxSPKIBytes || !keyDecode(der, &info) ||
		len(info.Bits.Bytes) == 0 || info.Bits.BitLength != len(info.Bits.Bytes)*8 {
		return PublicKey{}, ErrPublicKey
	}
	key, err := parseMaterial(der, info)
	if err != nil || len(key.canonical) == 0 {
		return PublicKey{}, ErrPublicKey
	}
	key.raw = bytes.Clone(der)
	key.oid = info.Algorithm.Algorithm.String()
	key.parameters = bytes.Clone(info.Algorithm.Parameters.FullBytes)
	return key, nil
}

// encoding/asn1 accepts trailing fields inside SEQUENCEs. Re-encode every
// decoded structure, including nested algorithm parameters, before use.
func keyDecode[T any](der []byte, dst *T) bool {
	rest, err := asn1.Unmarshal(der, dst)
	if err != nil || len(rest) != 0 {
		return false
	}
	normalized, err := asn1.Marshal(*dst)
	return err == nil && bytes.Equal(der, normalized)
}

const (
	oidMLDSA44 = "2.16.840.1.101.3.4.3.17"
	oidMLDSA65 = "2.16.840.1.101.3.4.3.18"
	oidMLDSA87 = "2.16.840.1.101.3.4.3.19"
)

func parseMaterial(der []byte, info keyInfo) (PublicKey, error) {
	oid := info.Algorithm.Algorithm
	raw := info.Bits.Bytes
	params := info.Algorithm.Parameters.FullBytes
	if composite.IsRFC10073OID(oid) {
		parsed, err := composite.ParseSubjectPublicKeyInfo(der, composite.DERLimits{
			MaxBytes: maxSPKIBytes, MaxDepth: 3, MaxElements: 4,
		})
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		return signaturePair(parsed.Profile(), raw)
	}
	if profile, err := compositekem.ProfileByOID(oid); err == nil {
		if _, err := compositekem.ParseSPKI(der); err != nil {
			return PublicKey{}, ErrPublicKey
		}
		return kemPair(profile, raw)
	}
	if _, err := mlkem.ProfileByOID(oid); err == nil {
		key, err := mlkem.ParseSPKI(der)
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		encoded, err := key.Bytes()
		if err != nil || !bytes.Equal(raw, encoded) {
			return PublicKey{}, ErrPublicKey
		}
		return single(oid.String(), nil, raw), nil
	}
	if profile, err := slhdsa.ProfileByOID(oid); err == nil {
		key, err := slhdsa.ParseSPKI(der)
		if err != nil || !bytes.Equal(key.Bytes(), raw) {
			return PublicKey{}, ErrPublicKey
		}
		// Prehash is a signing restriction. A change of mode cannot
		// bypass a block on the same FIPS 205 parameter set and material.
		pure, err := slhdsa.ProfileFor(profile.ParameterSet(), slhdsa.Pure)
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		materialOID, err := pure.OID()
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		return single(materialOID.String(), nil, raw), nil
	}
	var set mldsa.Parameters
	switch oid.String() {
	case oidMLDSA44:
		set = mldsa.MLDSA44()
	case oidMLDSA65:
		set = mldsa.MLDSA65()
	case oidMLDSA87:
		set = mldsa.MLDSA87()
	default:
		return traditional(oid.String(), params, raw)
	}
	key, err := mldsa.NewPublicKey(set, raw)
	if len(params) != 0 || err != nil || !bytes.Equal(key.Bytes(), raw) {
		return PublicKey{}, ErrPublicKey
	}
	return single(oid.String(), nil, raw), nil
}
