// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package slh_dsa

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"io"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore/internal"
	"golang.org/x/crypto/sha3"
)

// PreHash selects the FIPS 205 pre-hash fixed by an RFC 9909 HashSLH-DSA OID.
type PreHash uint8

const (
	PreHashSHA256 PreHash = iota + 1
	PreHashSHA512
	PreHashSHAKE128
	PreHashSHAKE256
)

var errHashProfile = errors.New("slh_dsa: pre-hash does not match parameter set")

// HashSLHSign signs a full message using FIPS 205 Algorithm 23. A nil random
// source selects deterministic signing, matching SLHSign. The caller must
// bind the selected pre-hash to its RFC 9909 signature OID.
func HashSLHSign(random io.Reader, message, context []byte, prehash PreHash, key SecretKey) (Signature, error) {
	mPrime, err := hashMPrime(message, context, prehash, key.params)
	if err != nil {
		return Signature{}, err
	}
	defer clear(mPrime)
	if random == nil {
		return Signature{
			params: key.params,
			sig:    internal.SLHSignInternalDeterministic(key.params, mPrime, key.sk),
		}, nil
	}
	addRand := make([]byte, key.params.N)
	defer clear(addRand)
	if _, err := io.ReadFull(random, addRand); err != nil {
		return Signature{}, err
	}
	return Signature{
		params: key.params,
		sig:    internal.SLHSignInternal(key.params, mPrime, key.sk, addRand),
	}, nil
}

// HashSLHVerify verifies a full message using FIPS 205 Algorithm 25.
func HashSLHVerify(message []byte, signature Signature, context []byte, prehash PreHash, key PublicKey) bool {
	if signature.params != key.params {
		return false
	}
	mPrime, err := hashMPrime(message, context, prehash, key.params)
	if err != nil {
		return false
	}
	defer clear(mPrime)
	return internal.SLHVerifyInternal(key.params, mPrime, signature.sig, key.pk)
}

func hashMPrime(message, context []byte, prehash PreHash, params internal.ParamSet) ([]byte, error) {
	if len(context) > 255 {
		return nil, errors.New("slh_dsa: context string is too long")
	}
	var oid []byte
	var digest []byte
	switch prehash {
	case PreHashSHA256:
		if params.N != 16 || !isSHA2(params) {
			return nil, errHashProfile
		}
		oid = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}
		sum := sha256.Sum256(message)
		digest = sum[:]
	case PreHashSHA512:
		if (params.N != 24 && params.N != 32) || !isSHA2(params) {
			return nil, errHashProfile
		}
		oid = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03}
		sum := sha512.Sum512(message)
		digest = sum[:]
	case PreHashSHAKE128:
		if params.N != 16 || !isSHAKE(params) {
			return nil, errHashProfile
		}
		oid = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b}
		digest = make([]byte, 32)
		sha3.ShakeSum128(digest, message)
	case PreHashSHAKE256:
		if (params.N != 24 && params.N != 32) || !isSHAKE(params) {
			return nil, errHashProfile
		}
		oid = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c}
		digest = make([]byte, 64)
		sha3.ShakeSum256(digest, message)
	default:
		return nil, errHashProfile
	}
	mPrime := make([]byte, 0, 2+len(context)+len(oid)+len(digest))
	mPrime = append(mPrime, 0x01, byte(len(context)))
	mPrime = append(mPrime, context...)
	mPrime = append(mPrime, oid...)
	mPrime = append(mPrime, digest...)
	clear(digest)
	return mPrime, nil
}

func isSHA2(params internal.ParamSet) bool {
	switch params.Funcs.(type) {
	case ParamSetSha2Cat1, ParamSetSha2Cat3, ParamSetSha2Cat5:
		return true
	default:
		return false
	}
}

func isSHAKE(params internal.ParamSet) bool {
	_, ok := params.Funcs.(ParamSetShake)
	return ok
}
