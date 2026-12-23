// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package popkem computes the ML-KEM or composite KEM proof for the experimental
// ACME pop-01 flow. It does not authorize or persist an ACME order.
package popkem

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

const proofSize = sha256.Size
const hkdfInfo = "ACME-pop-01-KEM v1"

// ErrInput means that a key, ciphertext, or raw newOrder payload is missing
// or malformed. Callers must map this error at their ACME trust boundary.
var ErrInput = errors.New("acme pop kem: invalid input")

// Challenge contains the ciphertext sent to the client and the verifier
// retained by the server. Verifier is SHA-256 of the client's 32-byte proof;
// it is not the proof itself. The caller owns the ciphertext and must store
// the verifier in the same transaction as the related ACME order and challenge.
type Challenge struct {
	Ciphertext []byte
	Verifier   [sha256.Size]byte
}

// NewChallenge encapsulates to a validated KEM key and binds the proof to
// the exact decoded JWS payload bytes of newOrder. A new invocation produces
// a fresh ciphertext; its verifier must never be reused for another order.
func NewChallenge(key *mlkem.PublicKey, rawNewOrder []byte) (Challenge, error) {
	if key == nil || len(rawNewOrder) == 0 {
		return Challenge{}, ErrInput
	}
	ciphertext, secret, err := mlkem.Encapsulate(key)
	if err != nil {
		return Challenge{}, ErrInput
	}
	defer clear(secret)
	proof, err := proofFromSecret(secret, rawNewOrder)
	if err != nil {
		return Challenge{}, err
	}
	verifier := sha256.Sum256(proof)
	clear(proof)
	return Challenge{Ciphertext: ciphertext, Verifier: verifier}, nil
}

// ClientProof decapsulates the challenge and returns T, the proof submitted
// in the ACME challenge response. The client owns and must clear T after the
// request is sent. The raw payload must be the same bytes sent at newOrder.
func ClientProof(key *mlkem.PrivateKey, ciphertext, rawNewOrder []byte) ([]byte, error) {
	if key == nil || len(ciphertext) == 0 || len(rawNewOrder) == 0 {
		return nil, ErrInput
	}
	secret, err := mlkem.Decapsulate(key, ciphertext)
	if err != nil {
		return nil, ErrInput
	}
	defer clear(secret)
	return proofFromSecret(secret, rawNewOrder)
}

// VerifyProof checks a candidate T against the stored V. The ACME layer must
// first authenticate the account and check order, challenge, and expiry; it
// must atomically consume V regardless of the verification result.
func VerifyProof(verifier [sha256.Size]byte, proof []byte) bool {
	if len(proof) != proofSize {
		return false
	}
	digest := sha256.Sum256(proof)
	return subtle.ConstantTimeCompare(digest[:], verifier[:]) == 1
}

func proofFromSecret(secret, rawNewOrder []byte) ([]byte, error) {
	macKey, err := hkdf.Key(sha256.New, secret, nil, hkdfInfo, sha256.Size)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)
	orderHash := sha256.Sum256(rawNewOrder)
	mac := hmac.New(sha256.New, macKey)
	if _, err := mac.Write(orderHash[:]); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}
