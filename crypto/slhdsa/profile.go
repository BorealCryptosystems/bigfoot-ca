// Package slhdsa binds the FIPS 205 parameter sets to the X.509 identifiers
// defined by RFC 9909. It does not process certificates or CRLs.
package slhdsa

import (
	"encoding/asn1"
	"errors"
	"fmt"

	slhcore "github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore"
)

// ErrProfile reports an unknown or mismatched algorithm profile.
var ErrProfile = errors.New("slhdsa: unsupported algorithm profile")

// Mode distinguishes the pure and prehashed algorithms. It is part of a key's
// identity and cannot be changed after generation or parsing.
type Mode uint8

const (
	// Pure signs the complete message without prehashing.
	Pure Mode = iota + 1
	// Hash applies the RFC 9909 prehash for the parameter set.
	Hash
)

// ParameterSet names one of the 12 FIPS 205 SLH-DSA parameter sets.
type ParameterSet uint8

// The constants name all FIPS 205 SHA2 and SHAKE sets at levels 128, 192,
// and 256, with small-signature (s) and fast-signature (f) variants.
const (
	SHA2_128s ParameterSet = iota + 1
	SHA2_128f
	SHA2_192s
	SHA2_192f
	SHA2_256s
	SHA2_256f
	SHAKE_128s
	SHAKE_128f
	SHAKE_192s
	SHAKE_192f
	SHAKE_256s
	SHAKE_256f
)

// Profile identifies one RFC 9909 algorithm, including its parameter set and
// pure or prehashed mode. Only profiles returned by Profiles, ProfileFor, or
// ProfileByOID are valid.
type Profile struct {
	set    ParameterSet
	mode   Mode
	suffix int
}

var profiles = [...]Profile{
	{SHA2_128s, Pure, 20},
	{SHA2_128f, Pure, 21},
	{SHA2_192s, Pure, 22},
	{SHA2_192f, Pure, 23},
	{SHA2_256s, Pure, 24},
	{SHA2_256f, Pure, 25},
	{SHAKE_128s, Pure, 26},
	{SHAKE_128f, Pure, 27},
	{SHAKE_192s, Pure, 28},
	{SHAKE_192f, Pure, 29},
	{SHAKE_256s, Pure, 30},
	{SHAKE_256f, Pure, 31},
	{SHA2_128s, Hash, 35},
	{SHA2_128f, Hash, 36},
	{SHA2_192s, Hash, 37},
	{SHA2_192f, Hash, 38},
	{SHA2_256s, Hash, 39},
	{SHA2_256f, Hash, 40},
	{SHAKE_128s, Hash, 41},
	{SHAKE_128f, Hash, 42},
	{SHAKE_192s, Hash, 43},
	{SHAKE_192f, Hash, 44},
	{SHAKE_256s, Hash, 45},
	{SHAKE_256f, Hash, 46},
}

var coreNames = [...]string{
	"",
	"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f",
	"SHA2-256s", "SHA2-256f", "SHAKE128s", "SHAKE128f",
	"SHAKE192s", "SHAKE192f", "SHAKE256s", "SHAKE256f",
}

// Profiles returns all 24 RFC 9909 profiles in OID order.
func Profiles() []Profile {
	return append([]Profile(nil), profiles[:]...)
}

// ProfileFor returns the profile for a FIPS 205 set and signature mode.
func ProfileFor(set ParameterSet, mode Mode) (Profile, error) {
	for _, p := range profiles {
		if p.set == set && p.mode == mode {
			return p, nil
		}
	}
	return Profile{}, ErrProfile
}

// ProfileByOID accepts only the 24 RFC 9909 object identifiers.
func ProfileByOID(oid asn1.ObjectIdentifier) (Profile, error) {
	if len(oid) != 9 || oid[0] != 2 || oid[1] != 16 || oid[2] != 840 ||
		oid[3] != 1 || oid[4] != 101 || oid[5] != 3 || oid[6] != 4 ||
		oid[7] != 3 {
		return Profile{}, ErrProfile
	}
	for _, p := range profiles {
		if oid[8] == p.suffix {
			return p, nil
		}
	}
	return Profile{}, ErrProfile
}

func (p Profile) valid() bool {
	for _, known := range profiles {
		if p == known {
			return true
		}
	}
	return false
}

// OID returns an independent copy of the profile's X.509 identifier.
func (p Profile) OID() (asn1.ObjectIdentifier, error) {
	if !p.valid() {
		return nil, ErrProfile
	}
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, p.suffix}, nil
}

// ParameterSet returns the FIPS 205 set fixed by the profile.
func (p Profile) ParameterSet() ParameterSet { return p.set }

// Mode returns the pure or prehashed mode fixed by the profile.
func (p Profile) Mode() Mode { return p.mode }

// String returns the name of the FIPS 205 set and its signature mode.
func (p Profile) String() string {
	if !p.valid() {
		return "invalid SLH-DSA profile"
	}
	name := coreNames[p.set]
	if p.set >= SHAKE_128s {
		name = fmt.Sprintf("SHAKE-%s", name[len("SHAKE"):])
	}
	if p.mode == Hash {
		return "HashSLH-DSA-" + name
	}
	return "SLH-DSA-" + name
}

func (p Profile) coreName() string {
	return coreNames[p.set]
}

func (p Profile) prehash() slhcore.PreHash {
	switch p.set {
	case SHA2_128s, SHA2_128f:
		return slhcore.PreHashSHA256
	case SHA2_192s, SHA2_192f, SHA2_256s, SHA2_256f:
		return slhcore.PreHashSHA512
	case SHAKE_128s, SHAKE_128f:
		return slhcore.PreHashSHAKE128
	case SHAKE_192s, SHAKE_192f, SHAKE_256s, SHAKE_256f:
		return slhcore.PreHashSHAKE256
	default:
		return 0
	}
}

// PublicKeySize returns the exact raw public-key size in bytes.
func (p Profile) PublicKeySize() int {
	if !p.valid() {
		return 0
	}
	params, _ := slhcore.GetParamSet(p.coreName())
	return 2 * int(params.N)
}

// PrivateKeySize returns the exact raw private-key size in bytes.
func (p Profile) PrivateKeySize() int {
	if !p.valid() {
		return 0
	}
	params, _ := slhcore.GetParamSet(p.coreName())
	return 4 * int(params.N)
}

// SignatureSize returns the exact raw signature size in bytes.
func (p Profile) SignatureSize() int {
	if !p.valid() {
		return 0
	}
	params, _ := slhcore.GetParamSet(p.coreName())
	n := int(params.N)
	return n + int(params.K)*(1+int(params.A))*n +
		(int(params.H)+int(params.D)*int(params.GetWOTSLen()))*n
}
