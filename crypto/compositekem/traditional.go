// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"

	"filippo.io/edwards25519"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
	"github.com/cloudflare/circl/dh/x448"
)

type ecPrivate struct {
	Version int
	Scalar  []byte
	Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

func (p parameters) encodeScalar(scalar []byte) ([]byte, error) {
	defer clear(scalar)
	return asn1.Marshal(ecPrivate{Version: 1, Scalar: scalar, Curve: p.curveOID()})
}

func (p parameters) generateTraditional() ([]byte, error) {
	switch p.kind {
	case rsaOAEP:
		key, err := rsa.GenerateKey(rand.Reader, p.bits)
		if err != nil {
			return nil, ErrKey
		}
		return x509.MarshalPKCS1PrivateKey(key), nil
	case nist, montgomery25519:
		key, err := p.curve().GenerateKey(rand.Reader)
		if err != nil {
			return nil, ErrKey
		}
		if p.kind == montgomery25519 {
			return key.Bytes(), nil
		}
		return p.encodeScalar(key.Bytes())
	case bp:
		key, err := brainpool.GenerateKey(p.bits)
		if err != nil {
			return nil, ErrKey
		}
		defer key.Destroy()
		return p.encodeScalar(key.Bytes())
	case montgomery448:
		scalar := make([]byte, x448.Size)
		if _, err := rand.Read(scalar); err != nil {
			clear(scalar)
			return nil, ErrKey
		}
		return scalar, nil
	default:
		return nil, ErrProfile
	}
}

func (p parameters) parseTraditionalPrivate(raw []byte) (traditionalPrivate, []byte, error) {
	switch p.kind {
	case rsaOAEP:
		// Bound work before calling the RSA decoder. Permit DER length
		// variations, but never a larger modulus or a multi-prime key.
		if !p.validRSAEnvelope(raw) {
			return nil, nil, ErrKey
		}
		key, err := x509.ParsePKCS1PrivateKey(raw)
		if err != nil || len(key.Primes) != 2 || key.N.BitLen() != p.bits {
			return nil, nil, ErrKey
		}
		canonical := x509.MarshalPKCS1PrivateKey(key)
		defer clear(canonical)
		if !bytes.Equal(raw, canonical) {
			return nil, nil, ErrKey
		}
		return rsaPrivate{key}, x509.MarshalPKCS1PublicKey(&key.PublicKey), nil
	case nist, bp:
		var ec ecPrivate
		rest, err := asn1.Unmarshal(raw, &ec)
		defer clear(ec.Scalar)
		if err != nil || len(rest) != 0 || ec.Version != 1 || len(ec.Scalar) != p.width() || !ec.Curve.Equal(p.curveOID()) {
			return nil, nil, ErrKey
		}
		canonical, err := asn1.Marshal(ec)
		defer clear(canonical)
		if err != nil || !bytes.Equal(raw, canonical) {
			return nil, nil, ErrKey
		}
		if p.kind == bp {
			key, err := brainpool.ParsePrivateKey(p.bits, ec.Scalar)
			if err != nil {
				return nil, nil, ErrKey
			}
			return bpPrivate{key, p.bits}, key.PublicKey().Bytes(), nil
		}
		return p.parseECDHPrivate(ec.Scalar)
	case montgomery25519:
		return p.parseECDHPrivate(raw)
	case montgomery448:
		if len(raw) != x448.Size {
			return nil, nil, ErrKey
		}
		key := new(x448.Key)
		copy(key[:], raw)
		var public x448.Key
		x448.KeyGen(&public, key)
		return x448Private{key}, public[:], nil
	default:
		return nil, nil, ErrProfile
	}
}

func (p parameters) parseECDHPrivate(raw []byte) (traditionalPrivate, []byte, error) {
	key, err := p.curve().NewPrivateKey(raw)
	if err != nil {
		return nil, nil, ErrKey
	}
	return ecdhPrivate{key}, key.PublicKey().Bytes(), nil
}

func (p parameters) validRSAEnvelope(raw []byte) bool {
	// RFC 8017 version 0 is exactly nine nonnegative DER integers.
	// Bound each field before the more expensive consistency checks.
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || !seq.IsCompound || seq.Tag != asn1.TagSequence {
		return false
	}
	tail := seq.Bytes
	for i := range 9 {
		var field asn1.RawValue
		tail, err = asn1.Unmarshal(tail, &field)
		if err != nil || field.Class != asn1.ClassUniversal || field.IsCompound || field.Tag != asn1.TagInteger || len(field.Bytes) == 0 || len(field.Bytes) > p.width()+1 {
			return false
		}
		if i == 0 && !bytes.Equal(field.Bytes, []byte{0}) {
			return false
		}
		if i == 1 && (len(field.Bytes) != p.width()+1 || field.Bytes[0] != 0 || field.Bytes[1] < 128) {
			return false
		}
	}
	return len(tail) == 0
}

func (p parameters) validTraditional(raw []byte) bool {
	if p.kind == rsaOAEP {
		key, err := x509.ParsePKCS1PublicKey(raw)
		return err == nil && key.N.BitLen() == p.bits && key.N.Bit(0) == 1 && key.E >= 3 && key.E%2 == 1 && bytes.Equal(raw, x509.MarshalPKCS1PublicKey(key))
	}
	if len(raw) != p.traditionalCTSize() {
		return false
	}
	switch p.kind {
	case nist:
		_, err := p.curve().NewPublicKey(raw)
		return err == nil
	case bp:
		_, err := brainpool.ParsePublicKey(p.bits, raw)
		return err == nil
	case montgomery25519, montgomery448:
		// RFC 7748 parsers alone need not reject low-order points. Check
		// the actual backend before accepting a public key for issuance.
		_, ss, err := p.encapsulateTraditional(raw)
		clear(ss)
		return err == nil
	default:
		return false
	}
}

func (p parameters) encapsulateTraditional(raw []byte) (ct, ss []byte, err error) {
	switch p.kind {
	case rsaOAEP:
		pub, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil || pub.N.BitLen() != p.bits {
			return nil, nil, ErrKey
		}
		secret := make([]byte, sha256.Size)
		if _, err := rand.Read(secret); err != nil {
			clear(secret)
			return nil, nil, ErrKey
		}
		ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, nil)
		if err != nil {
			clear(secret)
			return nil, nil, ErrEncapsulation
		}
		return ciphertext, secret, nil
	case nist, montgomery25519:
		key, err := p.curve().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, ErrKey
		}
		secret, err := ecdhPrivate{key}.decapsulate(raw)
		return key.PublicKey().Bytes(), secret, err
	case bp:
		key, err := brainpool.GenerateKey(p.bits)
		if err != nil {
			return nil, nil, ErrKey
		}
		defer key.Destroy()
		secret, err := bpPrivate{key, p.bits}.decapsulate(raw)
		return key.PublicKey().Bytes(), secret, err
	case montgomery448:
		var key, public x448.Key
		defer clear(key[:])
		if _, err := rand.Read(key[:]); err != nil {
			return nil, nil, ErrKey
		}
		x448.KeyGen(&public, &key)
		secret, err := x448Private{&key}.decapsulate(raw)
		return public[:], secret, err
	default:
		return nil, nil, ErrProfile
	}
}

type rsaPrivate struct{ key *rsa.PrivateKey }

func (k rsaPrivate) decapsulate(ct []byte) ([]byte, error) {
	ss, err := rsa.DecryptOAEP(sha256.New(), nil, k.key, ct, nil)
	if err != nil || len(ss) != sha256.Size {
		clear(ss)
		return nil, ErrCiphertext
	}
	return ss, nil
}
func (rsaPrivate) destroy() {} // The standard library owns the expanded key.

type ecdhPrivate struct{ key *ecdh.PrivateKey }

func (k ecdhPrivate) decapsulate(ct []byte) ([]byte, error) {
	peer, err := k.key.Curve().NewPublicKey(ct)
	if err != nil {
		return nil, ErrCiphertext
	}
	return k.key.ECDH(peer)
}
func (ecdhPrivate) destroy() {} // The standard library owns the scalar.

type bpPrivate struct {
	key  *brainpool.PrivateKey
	bits int
}

func (k bpPrivate) decapsulate(ct []byte) ([]byte, error) {
	peer, err := brainpool.ParsePublicKey(k.bits, ct)
	if err != nil {
		return nil, ErrCiphertext
	}
	return k.key.ECDH(peer)
}
func (k bpPrivate) destroy() { k.key.Destroy() }

type x448Private struct{ key *x448.Key }

func (k x448Private) decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != x448.Size {
		return nil, ErrCiphertext
	}
	var ss x448.Key
	peer := (*x448.Key)(ct)
	if !x448.Shared(&ss, k.key, peer) {
		clear(ss[:])
		return nil, ErrCiphertext
	}
	return ss[:], nil
}
func (k x448Private) destroy() { clear(k.key[:]) }

// ContainsPublicKey compares a candidate public key against the pair and
// each supported component. It does not establish provenance or ownership.
func (k *PublicKey) ContainsPublicKey(other crypto.PublicKey) bool {
	if k == nil || k.pq == nil {
		return false
	}
	switch pub := other.(type) {
	case *PublicKey:
		return k.SharesComponent(pub)
	case *mlkem.EncapsulationKey768:
		return pub != nil && k.params.pq == 768 && bytes.Equal(pub.Bytes(), k.pq.Bytes())
	case *mlkem.EncapsulationKey1024:
		return pub != nil && k.params.pq == 1024 && bytes.Equal(pub.Bytes(), k.pq.Bytes())
	case *rsa.PublicKey:
		if pub == nil || pub.N == nil || k.params.kind != rsaOAEP {
			return false
		}
		own, err := x509.ParsePKCS1PublicKey(k.traditional)
		return err == nil && pub.N.Cmp(own.N) == 0
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve == nil || pub.X == nil || pub.Y == nil || k.params.kind != nist {
			return false
		}
		point, err := pub.ECDH()
		return err == nil && k.ContainsPublicKey(point)
	case ed25519.PublicKey:
		if k.params.kind != montgomery25519 {
			return false
		}
		point, err := new(edwards25519.Point).SetBytes(pub)
		return err == nil && bytes.Equal(point.BytesMontgomery(), k.traditional)
	case *ecdh.PublicKey:
		return pub != nil && (k.params.kind == nist || k.params.kind == montgomery25519) && pub.Curve() == k.params.curve() && bytes.Equal(pub.Bytes(), k.traditional)
	case *brainpool.PublicKey:
		return pub != nil && k.params.kind == bp && bytes.Equal(pub.Bytes(), k.traditional)
	case *x448.Key:
		return pub != nil && k.params.kind == montgomery448 && bytes.Equal(pub[:], k.traditional)
	default:
		return false
	}
}
