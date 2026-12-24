// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// SignatureSubjectName classifies the verified public key, independently of
// the certificate signature. Key strength and proof are checked separately.
func SignatureSubjectName(pub crypto.PublicKey) (string, error) {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key != nil && key.N != nil && key.N.Sign() > 0 && key.E > 1 {
			return "RSA", nil
		}
	case *ecdsa.PublicKey:
		if key != nil && key.Curve != nil && key.X != nil && key.Y != nil && key.Curve.IsOnCurve(key.X, key.Y) {
			return "ECDSA", nil
		}
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return "Ed25519", nil
		}
	case *mldsa.PublicKey:
		if key != nil && mldsa.Supported && !reflect.ValueOf(*key).IsZero() {
			if name := key.Parameters().String(); capability.IsMLDSA(name) {
				return name, nil
			}
		}
	case *composite.PublicKey:
		if key != nil && key.Profile().Available() {
			return key.Profile().Name()
		}
	case *slhdsa.PublicKey:
		if key == nil {
			break
		}
		if _, err := key.Profile().OID(); err == nil {
			return key.Profile().String(), nil
		}
	}
	return "", errors.New("unsupported signature subject key")
}

// ValidateSignatureReplacement checks a verified old key and a proposed
// replacement. A new profile requires a new issuance authorization. Proof
// of possession, policy and certificate identity must be checked separately.
func ValidateSignatureReplacement(previous, replacement crypto.PublicKey) error {
	before, err := SignatureSubjectName(previous)
	after, nextErr := SignatureSubjectName(replacement)
	if err != nil || nextErr != nil || before != after {
		return errors.New("rekey must preserve the signature subject profile")
	}
	switch old := previous.(type) {
	case *composite.PublicKey:
		if !replacement.(*composite.PublicKey).Replaces(old) {
			return errors.New("both composite components must change")
		}
		return nil
	case *rsa.PublicKey:
		if old.N.BitLen() != replacement.(*rsa.PublicKey).N.BitLen() {
			return errors.New("rekey must preserve the RSA modulus size")
		}
	case *ecdsa.PublicKey:
		if old.Curve != replacement.(*ecdsa.PublicKey).Curve {
			return errors.New("rekey must preserve the ECDSA curve")
		}
	}
	key, ok := previous.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || key.Equal(replacement) {
		return errors.New("rekey requires a different public key")
	}
	return nil
}
