// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package compositekem implements the experimental draft-ietf-lamps-pq-composite-kem-24
// profiles. Its keys are dedicated to encapsulation, never to signatures.
// Applications must authenticate the resulting secret before accepting it.
package compositekem

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
)

var (
	ErrProfile       = errors.New("compositekem: unsupported profile")
	ErrKey           = errors.New("compositekem: invalid key")
	ErrEncoding      = errors.New("compositekem: invalid DER encoding")
	ErrCiphertext    = errors.New("compositekem: invalid ciphertext")
	ErrEncapsulation = errors.New("compositekem: encapsulation failed")
)

// Profile is the exact algorithm name from section 6, including the id- prefix.
type Profile string

const (
	MLKEM768RSA2048        Profile = "id-MLKEM768-RSA2048-SHA3-256"
	MLKEM768RSA3072        Profile = "id-MLKEM768-RSA3072-SHA3-256"
	MLKEM768RSA4096        Profile = "id-MLKEM768-RSA4096-SHA3-256"
	MLKEM768X25519         Profile = "id-MLKEM768-X25519-SHA3-256"
	MLKEM768P256           Profile = "id-MLKEM768-ECDH-P256-SHA3-256"
	MLKEM768P384           Profile = "id-MLKEM768-ECDH-P384-SHA3-256"
	MLKEM768BrainpoolP256  Profile = "id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256"
	MLKEM1024RSA3072       Profile = "id-MLKEM1024-RSA3072-SHA3-256"
	MLKEM1024P384          Profile = "id-MLKEM1024-ECDH-P384-SHA3-256"
	MLKEM1024BrainpoolP384 Profile = "id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256"
	MLKEM1024X448          Profile = "id-MLKEM1024-X448-SHA3-256"
	MLKEM1024P521          Profile = "id-MLKEM1024-ECDH-P521-SHA3-256"
)

type traditional uint8

const (
	rsaOAEP traditional = iota + 1
	nist
	bp
	montgomery25519
	montgomery448
)

type parameters struct {
	profile Profile
	suffix  int
	label   string
	pq      int
	kind    traditional
	bits    int
}

// The X25519 label is six bytes. It is not derived from the algorithm name.
func registry() [12]parameters {
	return [12]parameters{
		{MLKEM768RSA2048, 55, "MLKEM768-RSAOAEP2048", 768, rsaOAEP, 2048},
		{MLKEM768RSA3072, 56, "MLKEM768-RSAOAEP3072", 768, rsaOAEP, 3072},
		{MLKEM768RSA4096, 57, "MLKEM768-RSAOAEP4096", 768, rsaOAEP, 4096},
		{MLKEM768X25519, 58, "\x5c\x2e\x2f\x2f\x5e\x5c", 768, montgomery25519, 255},
		{MLKEM768P256, 59, "MLKEM768-P256", 768, nist, 256},
		{MLKEM768P384, 60, "MLKEM768-P384", 768, nist, 384},
		{MLKEM768BrainpoolP256, 61, "MLKEM768-BP256", 768, bp, 256},
		{MLKEM1024RSA3072, 62, "MLKEM1024-RSAOAEP3072", 1024, rsaOAEP, 3072},
		{MLKEM1024P384, 63, "MLKEM1024-P384", 1024, nist, 384},
		{MLKEM1024BrainpoolP384, 64, "MLKEM1024-BP384", 1024, bp, 384},
		{MLKEM1024X448, 65, "MLKEM1024-X448", 1024, montgomery448, 448},
		{MLKEM1024P521, 66, "MLKEM1024-P521", 1024, nist, 521},
	}
}

// Profiles lists the registered profiles in OID order, including those
// requiring a separate software backend. Call Available before activation.
func Profiles() []Profile {
	profiles := make([]Profile, 0, len(registry()))
	for _, p := range registry() {
		profiles = append(profiles, p.profile)
	}
	return profiles
}

func (profile Profile) params() (parameters, error) {
	for _, p := range registry() {
		if p.profile == profile {
			return p, nil
		}
	}
	return parameters{}, ErrProfile
}

// Available reports whether the software backend is compiled in.
func (profile Profile) Available() bool {
	p, err := profile.params()
	return err == nil && (p.kind != bp || brainpool.Available())
}

// OID returns a newly allocated object identifier.
func (profile Profile) OID() (asn1.ObjectIdentifier, error) {
	p, err := profile.params()
	if err != nil {
		return nil, err
	}
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, p.suffix}, nil
}

// ProfileByOID rejects unregistered arcs even when the last arc is known.
func ProfileByOID(oid asn1.ObjectIdentifier) (Profile, error) {
	if len(oid) != 9 || !oid[:8].Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6}) {
		return "", ErrProfile
	}
	for _, p := range registry() {
		if p.suffix == oid[8] {
			return p.profile, nil
		}
	}
	return "", ErrProfile
}

// CiphertextSize returns the exact wire size in bytes, or zero if unknown.
func (profile Profile) CiphertextSize() int {
	p, err := profile.params()
	if err != nil {
		return 0
	}
	return p.pqCTSize() + p.traditionalCTSize()
}
func (p parameters) pqPKSize() int {
	if p.pq == 768 {
		return mlkem.EncapsulationKeySize768
	}
	return mlkem.EncapsulationKeySize1024
}
func (p parameters) pqCTSize() int {
	if p.pq == 768 {
		return mlkem.CiphertextSize768
	}
	return mlkem.CiphertextSize1024
}
func (p parameters) width() int { return (p.bits + 7) / 8 }
func (p parameters) traditionalCTSize() int {
	if p.kind == nist || p.kind == bp {
		return 1 + 2*p.width()
	}
	return p.width()
}
func (p parameters) curve() ecdh.Curve {
	switch p.bits {
	case 255:
		return ecdh.X25519()
	case 256:
		return ecdh.P256()
	case 384:
		return ecdh.P384()
	case 521:
		return ecdh.P521()
	default:
		return nil
	}
}
func (p parameters) curveOID() asn1.ObjectIdentifier {
	if p.kind == bp {
		if p.bits == 256 {
			return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
		}
		return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}
	}
	switch p.bits {
	case 256:
		return asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	case 384:
		return asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	case 521:
		return asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	default:
		return nil
	}
}
