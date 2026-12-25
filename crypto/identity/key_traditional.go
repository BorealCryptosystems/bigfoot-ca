// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"filippo.io/edwards25519"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/math/fp25519"
	"github.com/cloudflare/circl/math/fp448"
	"github.com/cloudflare/circl/sign/ed448"
)

const (
	oidRSA     = "1.2.840.113549.1.1.1"
	oidPSS     = "1.2.840.113549.1.1.10"
	oidEC      = "1.2.840.10045.2.1"
	oidP256    = "1.2.840.10045.3.1.7"
	oidP384    = "1.3.132.0.34"
	oidP521    = "1.3.132.0.35"
	oidBP256   = "1.3.36.3.3.2.8.1.1.7"
	oidBP384   = "1.3.36.3.3.2.8.1.1.11"
	oidEd25519 = "1.3.101.112"
	oidEd448   = "1.3.101.113"
	oidX25519  = "1.3.101.110"
	oidX448    = "1.3.101.111"
)

func traditional(oid string, params, raw []byte) (PublicKey, error) {
	switch oid {
	case oidRSA, oidPSS:
		public, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil || public.N.BitLen() < 1024 || public.N.BitLen() > MaxRSAModulusBits ||
			public.N.Bit(0) == 0 ||
			public.E < 3 || public.E%2 == 0 || !bytes.Equal(raw, x509.MarshalPKCS1PublicKey(public)) {
			return PublicKey{}, ErrPublicKey
		}
		if oid == oidRSA && !bytes.Equal(params, asn1.NullBytes) ||
			oid == oidPSS && !validPSS(params, public.N.BitLen()) {
			return PublicKey{}, ErrPublicKey
		}
		// PKCS #1 fixes the minimal DER encoding of both N and E. A
		// shared modulus is a separate conflict, not equality of keys.
		k := single(oidRSA, nil, raw)
		k.alias = tuple("bigfoot/rsa-modulus/v1", public.N.Bytes())
		return withAlias(k)
	case oidEC:
		var curve asn1.ObjectIdentifier
		if !keyDecode(params, &curve) {
			return PublicKey{}, ErrPublicKey
		}
		return ellipticKey(curve.String(), raw)
	}
	if len(params) != 0 {
		return PublicKey{}, ErrPublicKey
	}
	switch oid {
	case oidEd25519:
		point, err := new(edwards25519.Point).SetBytes(raw)
		if err != nil || !bytes.Equal(point.Bytes(), raw) ||
			new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return PublicKey{}, ErrPublicKey
		}
		k := single(oid, nil, raw)
		k.alias = tuple("bigfoot/montgomery25519/v1", point.BytesMontgomery())
		return withAlias(k)
	case oidEd448:
		if len(raw) != ed448.PublicKeySize {
			return PublicKey{}, ErrPublicKey
		}
		point, err := goldilocks.FromBytes(raw)
		if err != nil {
			return PublicKey{}, ErrPublicKey
		}
		normalized, err := point.MarshalBinary()
		point.Double()
		point.Double()
		if err != nil || !bytes.Equal(normalized, raw) || point.IsIdentity() {
			return PublicKey{}, ErrPublicKey
		}
	case oidX25519:
		if !validX25519(raw) {
			return PublicKey{}, ErrPublicKey
		}
		k := single(oid, nil, raw)
		k.alias = tuple("bigfoot/montgomery25519/v1", raw)
		return withAlias(k)
	case oidX448:
		if !validX448(raw) {
			return PublicKey{}, ErrPublicKey
		}
	default:
		return PublicKey{}, ErrPublicKey
	}
	return single(oid, nil, raw), nil
}

// A missing alias for a family requiring one must not disable the
// cross-family or shared-modulus check.
func withAlias(k PublicKey) (PublicKey, error) {
	if len(k.canonical) == 0 || len(k.alias) == 0 {
		return PublicKey{}, ErrPublicKey
	}
	return k, nil
}

func ellipticKey(curve string, raw []byte) (PublicKey, error) {
	var group elliptic.Curve
	switch curve {
	case oidP256:
		group = elliptic.P256()
	case oidP384:
		group = elliptic.P384()
	case oidP521:
		group = elliptic.P521()
	case oidBP256, oidBP384:
		bits := 256
		if curve == oidBP384 {
			bits = 384
		}
		if _, err := brainpool.ParsePublicKey(bits, raw); err != nil {
			return PublicKey{}, ErrPublicKey
		}
	default:
		return PublicKey{}, ErrPublicKey
	}
	if group != nil {
		if _, err := ecdsa.ParseUncompressedPublicKey(group, raw); err != nil {
			return PublicKey{}, ErrPublicKey
		}
	}
	return single(oidEC, []byte(curve), raw), nil
}

// Require canonical field elements even though RFC 7748 key agreement
// accepts aliases. Use the existing backend's low-order checks. No derived
// shared value is returned or retained.
func validX25519(raw []byte) bool {
	if len(raw) != fp25519.Size || raw[len(raw)-1]&0x80 != 0 {
		return false
	}
	point := fp25519.Elt(raw)
	fp25519.Modp(&point)
	if !bytes.Equal(point[:], raw) {
		return false
	}
	var secret, shared x25519.Key
	defer clear(secret[:])
	defer clear(shared[:])
	_, err := rand.Read(secret[:])
	return err == nil && x25519.Shared(&shared, &secret, (*x25519.Key)(&point))
}

func validX448(raw []byte) bool {
	if len(raw) != fp448.Size {
		return false
	}
	point := fp448.Elt(raw)
	fp448.Modp(&point)
	if !bytes.Equal(point[:], raw) {
		return false
	}
	var secret, shared x448.Key
	defer clear(secret[:])
	defer clear(shared[:])
	_, err := rand.Read(secret[:])
	return err == nil && x448.Shared(&shared, &secret, (*x448.Key)(&point))
}

// RFC 4055 allows absent PSS parameters on a public key. When present,
// admit the SHA-2/MGF1 profiles used by the project. An explicit default
// salt length or trailer field is not DER. Retain the exact restrictions
// on the SPKI, outside the identity of the modulus and exponent.
type pssRestrictions struct {
	Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MGF  pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	Salt int                      `asn1:"optional,explicit,tag:2,default:20"`
}

func validPSS(der []byte, bits int) bool {
	if len(der) == 0 {
		return true
	}
	var restrictions pssRestrictions
	var maskHash pkix.AlgorithmIdentifier
	if !keyDecode(der, &restrictions) || restrictions.MGF.Algorithm.String() != "1.2.840.113549.1.1.8" ||
		!keyDecode(restrictions.MGF.Parameters.FullBytes, &maskHash) ||
		!maskHash.Algorithm.Equal(restrictions.Hash.Algorithm) {
		return false
	}
	for _, hash := range []pkix.AlgorithmIdentifier{restrictions.Hash, maskHash} {
		if p := hash.Parameters.FullBytes; len(p) > 0 && !bytes.Equal(p, asn1.NullBytes) {
			return false
		}
	}
	var size int
	switch restrictions.Hash.Algorithm.String() {
	case "2.16.840.1.101.3.4.2.1":
		size = 32
	case "2.16.840.1.101.3.4.2.2":
		size = 48
	case "2.16.840.1.101.3.4.2.3":
		size = 64
	default:
		return false
	}
	return restrictions.Salt >= 0 && restrictions.Salt <= (bits-1+7)/8-size-2
}
