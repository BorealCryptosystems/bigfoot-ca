// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import (
	"crypto"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

// Available reports whether software operations exist for this exact profile.
func (profile Profile) Available() bool {
	_, err := profile.scheme()
	return err == nil || compositekem.Profile(profile).Available()
}

// IsComposite identifies profiles that combine two KEM components.
func (profile Profile) IsComposite() bool {
	_, err := compositekem.Profile(profile).OID()
	return err == nil
}

// CiphertextSize returns the wire size for the selected KEM or zero if unknown.
func (profile Profile) CiphertextSize() int {
	if s, err := profile.scheme(); err == nil {
		return s.CiphertextSize()
	}
	return compositekem.Profile(profile).CiphertextSize()
}

// SharesComponent detects an incomplete rekey of a composite subject.
func (key *PublicKey) SharesComponent(other *PublicKey) bool {
	return key != nil && other != nil && key.combined != nil && other.combined != nil && key.combined.SharesComponent(other.combined)
}

// ContainsPublicKey reports reuse of an account signature key as a component.
// FIPS 203 public keys cannot be used as account signature keys.
func (key *PublicKey) ContainsPublicKey(other crypto.PublicKey) bool {
	return key != nil && key.combined != nil && key.combined.ContainsPublicKey(other)
}
