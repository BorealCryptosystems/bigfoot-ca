// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	stdkem "crypto/mlkem"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Only called after the owning parser has validated the complete pair.
// The registries define the boundary and the traditional algorithm. Never
// guess either from the length of a user-supplied key.
func signaturePair(profile composite.Profile, raw []byte) (PublicKey, error) {
	var pq, trad string
	var width int
	switch {
	case profile >= composite.MLDSA44RSA2048PSS && profile <= composite.MLDSA44P256:
		pq, width = oidMLDSA44, mldsa.MLDSA44PublicKeySize
	case profile >= composite.MLDSA65RSA3072PSS && profile <= composite.MLDSA65Ed25519:
		pq, width = oidMLDSA65, mldsa.MLDSA65PublicKeySize
	case profile >= composite.MLDSA87P384 && profile <= composite.MLDSA87P521:
		pq, width = oidMLDSA87, mldsa.MLDSA87PublicKeySize
	default:
		return PublicKey{}, ErrPublicKey
	}
	switch profile {
	case composite.MLDSA44RSA2048PSS, composite.MLDSA44RSA2048PKCS15,
		composite.MLDSA65RSA3072PSS, composite.MLDSA65RSA3072PKCS15,
		composite.MLDSA65RSA4096PSS, composite.MLDSA65RSA4096PKCS15,
		composite.MLDSA87RSA3072PSS, composite.MLDSA87RSA4096PSS:
		trad = oidRSA
	case composite.MLDSA44Ed25519, composite.MLDSA65Ed25519:
		trad = oidEd25519
	case composite.MLDSA87Ed448:
		trad = oidEd448
	case composite.MLDSA44P256, composite.MLDSA65P256:
		trad = oidP256
	case composite.MLDSA65P384, composite.MLDSA87P384:
		trad = oidP384
	case composite.MLDSA87P521:
		trad = oidP521
	case composite.MLDSA65BrainpoolP256:
		trad = oidBP256
	case composite.MLDSA87BrainpoolP384:
		trad = oidBP384
	default:
		return PublicKey{}, ErrPublicKey
	}
	return pair(pq, width, trad, raw)
}

func kemPair(profile compositekem.Profile, raw []byte) (PublicKey, error) {
	var pq mlkem.Profile
	var trad string
	switch profile {
	case compositekem.MLKEM768RSA2048, compositekem.MLKEM768RSA3072, compositekem.MLKEM768RSA4096:
		pq, trad = mlkem.MLKEM768, oidRSA
	case compositekem.MLKEM768X25519:
		pq, trad = mlkem.MLKEM768, oidX25519
	case compositekem.MLKEM768P256:
		pq, trad = mlkem.MLKEM768, oidP256
	case compositekem.MLKEM768P384:
		pq, trad = mlkem.MLKEM768, oidP384
	case compositekem.MLKEM768BrainpoolP256:
		pq, trad = mlkem.MLKEM768, oidBP256
	case compositekem.MLKEM1024RSA3072:
		pq, trad = mlkem.MLKEM1024, oidRSA
	case compositekem.MLKEM1024P384:
		pq, trad = mlkem.MLKEM1024, oidP384
	case compositekem.MLKEM1024BrainpoolP384:
		pq, trad = mlkem.MLKEM1024, oidBP384
	case compositekem.MLKEM1024X448:
		pq, trad = mlkem.MLKEM1024, oidX448
	case compositekem.MLKEM1024P521:
		pq, trad = mlkem.MLKEM1024, oidP521
	default:
		return PublicKey{}, ErrPublicKey
	}
	oid, err := pq.OID()
	if err != nil {
		return PublicKey{}, ErrPublicKey
	}
	width := stdkem.EncapsulationKeySize768
	if pq == mlkem.MLKEM1024 {
		width = stdkem.EncapsulationKeySize1024
	}
	return pair(oid.String(), width, trad, raw)
}

func pair(pq string, width int, trad string, raw []byte) (PublicKey, error) {
	if width <= 0 || width >= len(raw) {
		return PublicKey{}, ErrPublicKey
	}
	first := single(pq, nil, raw[:width])
	var second PublicKey
	var err error
	switch trad {
	case oidRSA:
		second, err = traditional(oidRSA, asn1.NullBytes, raw[width:])
	case oidP256, oidP384, oidP521, oidBP256, oidBP384:
		second, err = ellipticKey(trad, raw[width:])
	default:
		second, err = traditional(trad, nil, raw[width:])
	}
	if err != nil {
		return PublicKey{}, ErrPublicKey
	}
	if len(first.canonical) == 0 || len(second.canonical) == 0 {
		return PublicKey{}, ErrPublicKey
	}
	canonical := tuple("bigfoot/pair/v1", first.canonical, second.canonical)
	if len(canonical) == 0 {
		return PublicKey{}, ErrPublicKey
	}
	return PublicKey{
		canonical:  canonical,
		components: []PublicKey{first, second},
	}, nil
}
