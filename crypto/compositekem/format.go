// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"bytes"
	"crypto/subtle"
	"encoding/asn1"
)

const (
	// The largest normal public key is 1966 bytes. Allow variation of
	// the DER-encoded RSA exponent, not of the required modulus size.
	maxPublicSize = 2048
	maxSPKISize   = maxPublicSize + 64
	// Enough for a 4096-bit two-prime RSA private key and optional SPKI bits.
	maxPrivateSize = 3072
	maxPrivateDER  = maxPrivateSize + maxPublicSize + 64
)

type identifier struct {
	Algorithm asn1.ObjectIdentifier
}

type publicInfo struct {
	Algorithm identifier
	Key       asn1.BitString
}

type privateInfo struct {
	Version   int
	Algorithm identifier
	Key       []byte
	Public    asn1.BitString `asn1:"optional,tag:1"`
}

func bitString(data []byte) asn1.BitString {
	return asn1.BitString{Bytes: data, BitLength: len(data) * 8}
}

// MarshalSPKI returns a DER SubjectPublicKeyInfo with absent parameters.
func MarshalSPKI(key *PublicKey) ([]byte, error) {
	raw, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	oid, err := key.Profile().OID()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(publicInfo{
		Algorithm: identifier{Algorithm: oid},
		Key:       bitString(raw),
	})
}

// ParseSPKI requires a single DER object with exactly the expected fields.
func ParseSPKI(der []byte) (*PublicKey, error) {
	if len(der) == 0 || len(der) > maxSPKISize {
		return nil, ErrEncoding
	}
	var info publicInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || info.Key.BitLength != 8*len(info.Key.Bytes) {
		return nil, ErrEncoding
	}
	// encoding/asn1 allows trailing elements inside a SEQUENCE. Re-encoding
	// also rejects parameters, including NULL, in the AlgorithmIdentifier.
	canonical, err := asn1.Marshal(info)
	if err != nil || !bytes.Equal(der, canonical) {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(profile, info.Key.Bytes)
}

// MarshalPKCS8 returns unencrypted PKCS#8 DER, version 0. The caller must
// protect the result before persistence and clear it once no longer needed.
func MarshalPKCS8(key *PrivateKey) ([]byte, error) {
	return marshalPrivate(key, false)
}

// MarshalOneAsymmetricKey includes the corresponding public key (version 1).
// The same protection requirements as MarshalPKCS8 apply.
func MarshalOneAsymmetricKey(key *PrivateKey) ([]byte, error) {
	return marshalPrivate(key, true)
}

func marshalPrivate(key *PrivateKey, includePublic bool) ([]byte, error) {
	if key == nil {
		return nil, ErrKey
	}
	key.mu.RLock()
	defer key.mu.RUnlock()
	if key.public == nil {
		return nil, ErrKey
	}
	oid, err := key.profile.OID()
	if err != nil {
		return nil, err
	}
	info := privateInfo{
		Algorithm: identifier{Algorithm: oid},
		Key:       key.raw,
	}
	if includePublic {
		raw, err := key.public.Bytes()
		if err != nil {
			return nil, err
		}
		info.Version = 1
		info.Public = bitString(raw)
	}
	return asn1.Marshal(info)
}

// ParsePKCS8 accepts version 0 or version 1 with the matching public key.
// It owns its copy of the seed and performs a pairwise KEM consistency test.
// The caller remains responsible for the input and for component provenance.
func ParsePKCS8(der []byte) (*PrivateKey, error) {
	if len(der) == 0 || len(der) > maxPrivateDER {
		return nil, ErrEncoding
	}
	var info privateInfo
	rest, err := asn1.Unmarshal(der, &info)
	defer clear(info.Key)
	if err != nil || len(rest) != 0 || len(info.Key) > maxPrivateSize || info.Public.BitLength != len(info.Public.Bytes)*8 {
		return nil, ErrEncoding
	}
	switch info.Version {
	case 0:
		if info.Public.Bytes != nil {
			return nil, ErrEncoding
		}
	case 1:
		if len(info.Public.Bytes) == 0 || len(info.Public.Bytes) > maxPublicSize {
			return nil, ErrEncoding
		}
	default:
		return nil, ErrEncoding
	}
	canonical, err := asn1.Marshal(info)
	defer clear(canonical)
	if err != nil || subtle.ConstantTimeCompare(der, canonical) != 1 {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	p, err := profile.params()
	if err != nil {
		return nil, err
	}
	key, err := p.parsePrivate(info.Key)
	if err != nil {
		return nil, err
	}
	if info.Version == 1 {
		raw, err := key.public.Bytes()
		if err != nil || !bytes.Equal(raw, info.Public.Bytes) {
			key.Destroy()
			return nil, ErrKey
		}
	}
	if !key.pairwiseCheck() {
		key.Destroy()
		return nil, ErrKey
	}
	return key, nil
}
