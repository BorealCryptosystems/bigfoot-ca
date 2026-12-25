// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var errSigner = errors.New("invalid issuer public key")

// ParseSingleSigner identifies the exact signing profile of a non-composite
// issuer key. It neither checks possession nor selects a provider.
func ParseSingleSigner(spki []byte) (crypto.PublicKey, Algorithm, error) {
	var profile Algorithm
	if slh, err := slhdsa.ParseSPKI(spki); err == nil {
		profile.Name = slh.Profile().String()
		return slh, profile, nil
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, profile, errSigner
	}
	switch pub := parsed.(type) {
	case *ecdsa.PublicKey:
		profile.Name = "ECDSA"
		profile.Curve = pub.Curve.Params().Name
		if profile.Curve != "P-256" && profile.Curve != "P-384" && profile.Curve != "P-521" {
			return nil, profile, errSigner
		}
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		if bits < 2048 || bits > identity.MaxRSAModulusBits || bits%8 != 0 {
			return nil, profile, errSigner
		}
		profile.Name = "RSA"
		profile.Bits = uint32(bits)
	case ed25519.PublicKey:
		profile.Name = "Ed25519"
	case *mldsa.PublicKey:
		profile.Name = pub.Parameters().String()
	default:
		return nil, profile, errSigner
	}
	return parsed, profile, nil
}
