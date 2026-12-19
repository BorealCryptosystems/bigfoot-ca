//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"errors"

	"github.com/miekg/pkcs11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type pqKind uint8

const (
	pqMLDSA pqKind = iota + 1
	pqSLHDSA
	pqEd25519
	pqECDSA
)

type pqProfile struct {
	kind         pqKind
	name         string
	parameterSet uint
	slh          slhdsa.Profile
}

func parsePQProfile(name string) (pqProfile, error) {
	if name == "Ed25519" {
		return pqProfile{kind: pqEd25519, name: name}, nil
	}
	if mldsa.Supported {
		switch name {
		case "ML-DSA-44":
			return pqProfile{kind: pqMLDSA, name: name, parameterSet: parameterSetMLDSA44}, nil
		case "ML-DSA-65":
			return pqProfile{kind: pqMLDSA, name: name, parameterSet: parameterSetMLDSA65}, nil
		case "ML-DSA-87":
			return pqProfile{kind: pqMLDSA, name: name, parameterSet: parameterSetMLDSA87}, nil
		}
	}
	for _, profile := range slhdsa.Profiles() {
		if name != profile.String() {
			continue
		}
		parameterSet, err := slhParameterSet(profile.ParameterSet())
		if err != nil {
			return pqProfile{}, err
		}
		return pqProfile{
			kind:         pqSLHDSA,
			name:         name,
			parameterSet: parameterSet,
			slh:          profile,
		}, nil
	}
	return pqProfile{}, errors.New("unsupported PKCS#11 signature profile")
}

func (profile pqProfile) keyType() uint {
	if profile.kind == pqMLDSA {
		return keyTypeMLDSA
	}
	if profile.kind == pqEd25519 {
		return keyTypeECEdwards
	}
	if profile.kind == pqECDSA {
		return pkcs11.CKK_EC
	}
	return keyTypeSLHDSA
}

func (profile pqProfile) keyGenerationMechanism() uint {
	if profile.kind == pqMLDSA {
		return mechanismMLDSAKeyPairGen
	}
	if profile.kind == pqEd25519 {
		return mechanismECEdwardsKeyPairGen
	}
	return mechanismSLHDSAKeyPairGen
}

func (profile pqProfile) signMechanism() (*pkcs11.Mechanism, error) {
	if profile.kind == pqMLDSA && profile.name != "" {
		return pkcs11.NewMechanism(mechanismMLDSA, nil), nil
	}
	if profile.kind == pqSLHDSA {
		return slhSignMechanism(profile.slh)
	}
	if profile.kind == pqEd25519 {
		return pkcs11.NewMechanism(mechanismEdDSA, nil), nil
	}
	return nil, errors.New("unsupported PKCS#11 signature profile")
}

// These numeric identifiers are from OASIS PKCS #11 v3.2, pkcs11t.h, at
// revision 858bfc8b93ded02a40886e2321240b5978e1aa42. The existing
// miekg/pkcs11 binding has the v2.40 identifiers only. The v3.2 mechanisms
// selected here take a complete message and have an optional context
// parameter. A nil parameter means an empty context and hedge preferred.
const (
	mechanismMLDSAKeyPairGen     uint = 0x0000001c
	mechanismMLDSA               uint = 0x0000001d
	mechanismSLHDSAKeyPairGen    uint = 0x0000002d
	mechanismSLHDSA              uint = 0x0000002e
	mechanismHashSLHDSASHA256    uint = 0x00000037
	mechanismHashSLHDSASHA512    uint = 0x00000039
	mechanismHashSLHDSASHAKE128  uint = 0x0000003e
	mechanismHashSLHDSASHAKE256  uint = 0x0000003f
	keyTypeMLDSA                 uint = 0x0000004a
	keyTypeSLHDSA                uint = 0x0000004b
	keyTypeECEdwards             uint = 0x00000040
	mechanismECEdwardsKeyPairGen uint = 0x00001055
	mechanismEdDSA               uint = 0x00001057
	attributeParameterSet        uint = 0x0000061d
	parameterSetMLDSA44          uint = 0x00000001
	parameterSetMLDSA65          uint = 0x00000002
	parameterSetMLDSA87          uint = 0x00000003
	parameterSetSLHDSASHA2_128s  uint = 0x00000001
	parameterSetSLHDSASHAKE_128s uint = 0x00000002
	parameterSetSLHDSASHA2_128f  uint = 0x00000003
	parameterSetSLHDSASHAKE_128f uint = 0x00000004
	parameterSetSLHDSASHA2_192s  uint = 0x00000005
	parameterSetSLHDSASHAKE_192s uint = 0x00000006
	parameterSetSLHDSASHA2_192f  uint = 0x00000007
	parameterSetSLHDSASHAKE_192f uint = 0x00000008
	parameterSetSLHDSASHA2_256s  uint = 0x00000009
	parameterSetSLHDSASHAKE_256s uint = 0x0000000a
	parameterSetSLHDSASHA2_256f  uint = 0x0000000b
	parameterSetSLHDSASHAKE_256f uint = 0x0000000c
)

func slhParameterSet(set slhdsa.ParameterSet) (uint, error) {
	switch set {
	case slhdsa.SHA2_128s:
		return parameterSetSLHDSASHA2_128s, nil
	case slhdsa.SHAKE_128s:
		return parameterSetSLHDSASHAKE_128s, nil
	case slhdsa.SHA2_128f:
		return parameterSetSLHDSASHA2_128f, nil
	case slhdsa.SHAKE_128f:
		return parameterSetSLHDSASHAKE_128f, nil
	case slhdsa.SHA2_192s:
		return parameterSetSLHDSASHA2_192s, nil
	case slhdsa.SHAKE_192s:
		return parameterSetSLHDSASHAKE_192s, nil
	case slhdsa.SHA2_192f:
		return parameterSetSLHDSASHA2_192f, nil
	case slhdsa.SHAKE_192f:
		return parameterSetSLHDSASHAKE_192f, nil
	case slhdsa.SHA2_256s:
		return parameterSetSLHDSASHA2_256s, nil
	case slhdsa.SHAKE_256s:
		return parameterSetSLHDSASHAKE_256s, nil
	case slhdsa.SHA2_256f:
		return parameterSetSLHDSASHA2_256f, nil
	case slhdsa.SHAKE_256f:
		return parameterSetSLHDSASHAKE_256f, nil
	default:
		return 0, errors.New("unsupported SLH-DSA parameter set")
	}
}

func slhSignMechanism(profile slhdsa.Profile) (*pkcs11.Mechanism, error) {
	if _, err := slhdsa.ProfileFor(profile.ParameterSet(), profile.Mode()); err != nil {
		return nil, errors.New("unsupported SLH-DSA profile")
	}
	if profile.Mode() == slhdsa.Pure {
		return pkcs11.NewMechanism(mechanismSLHDSA, nil), nil
	}
	var mechanism uint
	switch profile.ParameterSet() {
	case slhdsa.SHA2_128s, slhdsa.SHA2_128f:
		mechanism = mechanismHashSLHDSASHA256
	case slhdsa.SHA2_192s, slhdsa.SHA2_192f,
		slhdsa.SHA2_256s, slhdsa.SHA2_256f:
		mechanism = mechanismHashSLHDSASHA512
	case slhdsa.SHAKE_128s, slhdsa.SHAKE_128f:
		mechanism = mechanismHashSLHDSASHAKE128
	case slhdsa.SHAKE_192s, slhdsa.SHAKE_192f,
		slhdsa.SHAKE_256s, slhdsa.SHAKE_256f:
		mechanism = mechanismHashSLHDSASHAKE256
	default:
		return nil, errors.New("unsupported SLH-DSA parameter set")
	}
	return pkcs11.NewMechanism(mechanism, nil), nil
}
