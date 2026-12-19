// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package signaturebound computes signature-size limits from verified public
// keys. The caller must bind the key to its issuer certificate before using
// a bound to authorize a signing effect.
package signaturebound

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var errUnsupported = errors.New("signature size bound is unavailable for this public key")

const maxInt = int(^uint(0) >> 1)

// MaxSignatureBytes returns the maximum length in bytes of one raw signature
// for a recognized public-key profile. ECDSA is bounded as DER ASN.1, not as
// a fixed-width pair of integers. Composite signatures concatenate their two
// components. This function performs no signing and does not account for the
// surrounding certificate/CRL DER; callers must project that envelope and
// reject an oversized result before committing a one-shot signing intent.
// A signer output must still be checked against this bound and verified.
func MaxSignatureBytes(public crypto.PublicKey) (int, error) {
	switch key := public.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil || key.N.Sign() <= 0 || key.E < 3 {
			return 0, errUnsupported
		}
		bits := key.N.BitLen()
		if bits <= 0 || bits > maxInt-7 {
			return 0, errUnsupported
		}
		return (bits + 7) / 8, nil
	case *ecdsa.PublicKey:
		return ecdsaDERBound(key)
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return 0, errUnsupported
		}
		return ed25519.SignatureSize, nil
	case *mldsa.PublicKey:
		if key == nil {
			return 0, errUnsupported
		}
		parameters := key.Parameters()
		if len(key.Bytes()) != parameters.PublicKeySize() {
			return 0, errUnsupported
		}
		switch parameters.String() {
		case "ML-DSA-44":
			return mldsa.MLDSA44SignatureSize, nil
		case "ML-DSA-65":
			return mldsa.MLDSA65SignatureSize, nil
		case "ML-DSA-87":
			return mldsa.MLDSA87SignatureSize, nil
		default:
			return 0, errUnsupported
		}
	case *slhdsa.PublicKey:
		if key == nil {
			return 0, errUnsupported
		}
		profile := key.Profile()
		if profile.SignatureSize() <= 0 || len(key.Bytes()) != profile.PublicKeySize() {
			return 0, errUnsupported
		}
		return profile.SignatureSize(), nil
	case *composite.PublicKey:
		return compositeBound(key)
	default:
		return 0, errUnsupported
	}
}

func ecdsaDERBound(key *ecdsa.PublicKey) (int, error) {
	if key == nil || key.X == nil || key.Y == nil || key.Curve == nil {
		return 0, errUnsupported
	}
	var scalarBytes int
	switch key.Curve {
	case elliptic.P256():
		scalarBytes = 32
	case elliptic.P384():
		scalarBytes = 48
	case elliptic.P521():
		scalarBytes = 66
	default:
		return 0, errUnsupported
	}
	if !key.Curve.IsOnCurve(key.X, key.Y) {
		return 0, errUnsupported
	}
	// A positive ASN.1 INTEGER may need one leading zero octet. Each integer
	// has a tag and DER length; the SEQUENCE wraps both complete integers.
	integerSize, ok := derTLVBytes(scalarBytes + 1)
	if !ok || integerSize > maxInt/2 {
		return 0, errUnsupported
	}
	sequenceSize, ok := derTLVBytes(2 * integerSize)
	if !ok {
		return 0, errUnsupported
	}
	return sequenceSize, nil
}

func compositeBound(key *composite.PublicKey) (int, error) {
	if key == nil {
		return 0, errUnsupported
	}
	profile := key.Profile()
	encoded := key.Bytes()
	if len(encoded) == 0 {
		return 0, errUnsupported
	}
	if _, err := composite.ParsePublicKey(profile, encoded); err != nil {
		return 0, errUnsupported
	}
	var pqBytes, traditionalBytes int
	switch profile {
	case composite.MLDSA44Ed25519:
		pqBytes = mldsa.MLDSA44SignatureSize
		traditionalBytes = ed25519.SignatureSize
	case composite.MLDSA65P256:
		pqBytes = mldsa.MLDSA65SignatureSize
		traditionalBytes = 72
	case composite.MLDSA87P384:
		pqBytes = mldsa.MLDSA87SignatureSize
		traditionalBytes = 104
	default:
		return 0, errUnsupported
	}
	if pqBytes <= 0 || traditionalBytes <= 0 || pqBytes > maxInt-traditionalBytes {
		return 0, errUnsupported
	}
	return pqBytes + traditionalBytes, nil
}

func derTLVBytes(content int) (int, bool) {
	if content < 0 {
		return 0, false
	}
	header := 2
	if content >= 128 {
		lengthBytes := 0
		for remaining := content; remaining > 0; remaining >>= 8 {
			lengthBytes++
		}
		header += lengthBytes
	}
	if content > maxInt-header {
		return 0, false
	}
	return header + content, true
}
