//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestMLDSAMechanismsAndParametersV32(t *testing.T) {
	// OASIS PKCS #11 v3.2, published pkcs11t.h revision
	// 858bfc8b93ded02a40886e2321240b5978e1aa42.
	if mechanismMLDSAKeyPairGen != 0x1c || mechanismMLDSA != 0x1d ||
		keyTypeMLDSA != 0x4a || attributeParameterSet != 0x61d ||
		parameterSetMLDSA44 != 1 || parameterSetMLDSA65 != 2 ||
		parameterSetMLDSA87 != 3 {
		t.Fatal("ML-DSA Cryptoki v3.2 identifiers changed")
	}
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		profile, err := parsePQProfile(name)
		if err != nil || profile.keyType() != 0x4a ||
			profile.keyGenerationMechanism() != 0x1c {
			t.Fatalf("%s: incorrect Cryptoki profile: %v", name, err)
		}
		mechanism, err := profile.signMechanism()
		if err != nil || mechanism.Mechanism != 0x1d || len(mechanism.Parameter) != 0 {
			t.Fatalf("%s: incorrect signing mechanism: %v", name, err)
		}
	}
}

func TestEd25519MechanismsV32(t *testing.T) {
	profile, err := parsePQProfile("Ed25519")
	if err != nil || profile.kind != pqEd25519 || profile.keyType() != 0x40 ||
		profile.keyGenerationMechanism() != 0x1055 ||
		keyTypeECEdwards != 0x40 || mechanismEdDSA != 0x1057 {
		t.Fatalf("incorrect PKCS #11 Ed25519 profile: %v", err)
	}
	mechanism, err := profile.signMechanism()
	if err != nil || mechanism.Mechanism != mechanismEdDSA || len(mechanism.Parameter) != 0 {
		t.Fatalf("incorrect EdDSA mechanism: %v", err)
	}
}

func TestSLHParameterSetV32(t *testing.T) {
	if mechanismSLHDSAKeyPairGen != 0x2d || keyTypeSLHDSA != 0x4b {
		t.Fatal("SLH-DSA Cryptoki v3.2 identifiers changed")
	}
	want := map[slhdsa.ParameterSet]uint{
		slhdsa.SHA2_128s:  1,
		slhdsa.SHAKE_128s: 2,
		slhdsa.SHA2_128f:  3,
		slhdsa.SHAKE_128f: 4,
		slhdsa.SHA2_192s:  5,
		slhdsa.SHAKE_192s: 6,
		slhdsa.SHA2_192f:  7,
		slhdsa.SHAKE_192f: 8,
		slhdsa.SHA2_256s:  9,
		slhdsa.SHAKE_256s: 10,
		slhdsa.SHA2_256f:  11,
		slhdsa.SHAKE_256f: 12,
	}
	for _, profile := range slhdsa.Profiles() {
		value, err := slhParameterSet(profile.ParameterSet())
		if err != nil || value != want[profile.ParameterSet()] {
			t.Fatalf("%s: parameter set = %d, %v", profile, value, err)
		}
	}
	if _, err := slhParameterSet(0); err == nil {
		t.Fatal("zero parameter set was accepted")
	}
}

func TestSLHSignMechanismV32(t *testing.T) {
	wantHash := map[slhdsa.ParameterSet]uint{
		slhdsa.SHA2_128s:  0x37,
		slhdsa.SHA2_128f:  0x37,
		slhdsa.SHA2_192s:  0x39,
		slhdsa.SHA2_192f:  0x39,
		slhdsa.SHA2_256s:  0x39,
		slhdsa.SHA2_256f:  0x39,
		slhdsa.SHAKE_128s: 0x3e,
		slhdsa.SHAKE_128f: 0x3e,
		slhdsa.SHAKE_192s: 0x3f,
		slhdsa.SHAKE_192f: 0x3f,
		slhdsa.SHAKE_256s: 0x3f,
		slhdsa.SHAKE_256f: 0x3f,
	}
	for _, profile := range slhdsa.Profiles() {
		mechanism, err := slhSignMechanism(profile)
		if err != nil || mechanism == nil || len(mechanism.Parameter) != 0 {
			t.Fatalf("%s: mechanism = %v, %v", profile, mechanism, err)
		}
		if profile.Mode() == slhdsa.Pure {
			if mechanism.Mechanism != 0x2e {
				t.Fatalf("%s: pure mechanism = %#x", profile, mechanism.Mechanism)
			}
		} else {
			if mechanism.Mechanism != wantHash[profile.ParameterSet()] {
				t.Fatalf("%s: prehash mechanism = %#x", profile, mechanism.Mechanism)
			}
		}
	}
	if mechanism, err := slhSignMechanism(slhdsa.Profile{}); err == nil || mechanism != nil {
		t.Fatal("invalid profile was accepted")
	}
}
