//go:build !(windows || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package localkey

import (
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func CreateEncrypted(string, composite.Profile, []byte) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
func OpenEncrypted(string, composite.Profile, []byte, []byte) (*Signer, error) {
	return nil, errors.ErrUnsupported
}
func EncryptedPublicKey(string, []byte) (*composite.PublicKey, error) {
	return nil, errors.ErrUnsupported
}
func OpenEncryptedKMS(string, composite.Profile, []byte, []byte) (*composite.KMSSigner, error) {
	return nil, errors.ErrUnsupported
}
