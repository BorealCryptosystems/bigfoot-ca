// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// CosignerIdentities validates the two public keys of the MTC CA-and-mirror
// profile and returns independent canonical identities in that order.
// Only ML-DSA-44 is admitted by this protocol profile. Missing, unsupported,
// malformed or shared material returns ErrCertificate and two zero values.
//
// These identities permit comparison with issuer keys and their components.
// They confer no permission, prove no private-key possession and replace
// neither the configured CA/mirror IDs nor the durable trust-state identity.
func CosignerIdentities(ca, mirror *mldsa.PublicKey) (identity.PublicKey, identity.PublicKey, error) {
	var empty identity.PublicKey
	parse := func(key *mldsa.PublicKey) (identity.PublicKey, error) {
		// Go rejects inspection of an uninitialized ML-DSA public key.
		if key == nil || *key == (mldsa.PublicKey{}) || key.Parameters().String() != "ML-DSA-44" {
			return empty, ErrCertificate
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return empty, ErrCertificate
		}
		value, err := identity.ParseSPKI(der)
		if err != nil {
			return empty, ErrCertificate
		}
		return value, nil
	}
	left, err := parse(ca)
	if err != nil {
		return empty, empty, err
	}
	right, err := parse(mirror)
	if err != nil {
		return empty, empty, err
	}
	shared, err := left.SharesMaterial(right)
	if err != nil || shared {
		return empty, empty, ErrCertificate
	}
	return left, right, nil
}
