//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"io"

	"github.com/ThalesGroup/crypto11"
)

// crypto11 pairs objects by ID and label. A fresh operation proves that the
// selected private object matches the public object before either is used.
func proveSigningPair(signer crypto11.Signer) error {
	if signer == nil {
		return errors.New("PKCS #11 signing key is absent")
	}
	var challenge [32]byte
	if _, err := io.ReadFull(rand.Reader, challenge[:]); err != nil {
		return errors.New("cannot verify PKCS #11 key pair")
	}
	switch public := signer.Public().(type) {
	case *ecdsa.PublicKey:
		_, _, hash, err := ecCurveParameters(public)
		if err != nil {
			return errors.New("PKCS #11 EC public key is invalid")
		}
		var digest []byte
		switch hash {
		case crypto.SHA256:
			value := sha256.Sum256(challenge[:])
			digest = value[:]
		case crypto.SHA384:
			value := sha512.Sum384(challenge[:])
			digest = value[:]
		case crypto.SHA512:
			value := sha512.Sum512(challenge[:])
			digest = value[:]
		}
		signature, err := signer.Sign(rand.Reader, digest, hash)
		if err != nil || !ecdsa.VerifyASN1(public, digest, signature) {
			return errors.New("PKCS #11 EC signing key pair mismatch")
		}
		return nil
	case *rsa.PublicKey:
		if public == nil || public.N == nil || public.N.Sign() <= 0 || public.E < 3 {
			return errors.New("PKCS #11 RSA public key is invalid")
		}
		digest := sha256.Sum256(challenge[:])
		signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err == nil && rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) == nil {
			return nil
		}
		pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		signature, err = signer.Sign(rand.Reader, digest[:], pss)
		if err == nil && rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature, pss) == nil {
			return nil
		}
		return errors.New("PKCS #11 RSA signing key pair mismatch")
	default:
		return errors.New("unsupported PKCS #11 signing key type")
	}
}

func proveDecryptionPair(signer crypto11.Signer) error {
	if signer == nil {
		return errors.New("PKCS #11 decryption key is absent")
	}
	public, ok := signer.Public().(*rsa.PublicKey)
	decrypter, decrypts := signer.(crypto.Decrypter)
	if !ok || public == nil || public.N == nil || public.N.Sign() <= 0 ||
		public.E < 3 || !decrypts {
		return errors.New("PKCS #11 decryption key is unavailable")
	}
	var challenge [32]byte
	if _, err := io.ReadFull(rand.Reader, challenge[:]); err != nil {
		return errors.New("cannot verify PKCS #11 decryption key")
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, challenge[:], nil)
	if err != nil {
		return errors.New("PKCS #11 RSA encryption proof failed")
	}
	plaintext, err := decrypter.Decrypt(rand.Reader, ciphertext,
		&rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil || !bytes.Equal(plaintext, challenge[:]) {
		return errors.New("PKCS #11 RSA decryption key pair mismatch")
	}
	return nil
}

func proveUsableKeyPair(signer crypto11.Signer) error {
	if proveSigningPair(signer) == nil || proveDecryptionPair(signer) == nil {
		return nil
	}
	return errors.New("PKCS #11 key pair could not be verified")
}
