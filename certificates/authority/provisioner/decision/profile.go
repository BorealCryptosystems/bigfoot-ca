// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// ExtendedUsages normalizes a set of recognized end-entity purposes. Adapters
// must reject unknown OIDs and malformed or duplicated extensions beforehand.
// Omission is represented by nil, never an explicitly empty sequence.
func ExtendedUsages(usages []x509.ExtKeyUsage) (uint32, bool) {
	if usages != nil && (len(usages) == 0 || len(usages) > int(x509.ExtKeyUsageMicrosoftKernelCodeSigning)) {
		return 0, false
	}
	var mask uint32
	for _, u := range usages {
		if u <= x509.ExtKeyUsageAny || u > x509.ExtKeyUsageMicrosoftKernelCodeSigning || mask&(1<<u) != 0 {
			return 0, false
		}
		mask |= 1 << u
	}
	return mask, true
}

// ValidSigner reports whether a CA signing profile is fully parameterized.
// Capability and possession are checked separately by the selected provider.
func (a Algorithm) ValidSigner() bool {
	return a.signing()
}

func (a Algorithm) signing() bool {
	switch a.Name {
	case "RSA":
		// Match the production RSA minimum independently of test-only overrides.
		return a.Curve == "" && a.Bits >= 2048 && a.Bits <= identity.MaxRSAModulusBits && a.Bits%8 == 0
	case "ECDSA":
		return a.Bits == 0 && (a.Curve == "P-256" || a.Curve == "P-384" || a.Curve == "P-521")
	default:
		return a.Curve == "" && a.Bits == 0 && (a.Name == "Ed25519" || capability.IsMLDSA(a.Name) ||
			capability.IsSLH(a.Name) || capability.IsComposite(a.Name))
	}
}

func (a Algorithm) kem() bool {
	if a.Curve != "" || a.Bits != 0 {
		return false
	}
	switch mlkem.Profile(a.Name) {
	case mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024:
		return true
	}
	return slices.Contains(compositekem.Profiles(), compositekem.Profile(a.Name))
}

func (a Algorithm) composite() bool {
	return capability.IsComposite(a.Name) || mlkem.Profile(a.Name).IsComposite()
}

func (p Profile) valid() bool {
	const known = (1 << (x509.ExtKeyUsageMicrosoftKernelCodeSigning + 1)) - 2
	if p.Extended&^known != 0 {
		return false
	}
	if p.Algorithm.kem() {
		return p.Usage == x509.KeyUsageKeyEncipherment
	}
	if !p.Algorithm.signing() || p.Usage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	mask := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	switch p.Algorithm.Name {
	case "RSA":
		mask |= x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment
	case "ECDSA":
		mask |= x509.KeyUsageKeyAgreement
		if p.Usage&x509.KeyUsageKeyAgreement != 0 {
			mask |= x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly
		}
	}
	return p.Usage&^mask == 0
}
