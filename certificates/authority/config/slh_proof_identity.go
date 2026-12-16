// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

const unassignedSLHAuthorityID = "00000000-0000-0000-0000-000000000000"

// SLHProofActive reports whether the v1 proof protocol is selected. Classic
// and ML-DSA authorities retain their existing routes unless explicitly
// enabled. An SLH issuer always selects the protocol.
func (c *Config) SLHProofActive() bool {
	if c == nil || c.AuthorityConfig == nil {
		return false
	}
	if capability.IsSLH(c.AuthorityConfig.X509Profile) {
		return true
	}
	return c.AuthorityConfig.SLHProof != nil && c.AuthorityConfig.SLHProof.Enabled
}

// ValidateSLHProofIdentity requires a stable, assigned logical CA ID before
// the HTTP proof protocol can start. It must remain unchanged when an
// intermediate rotates and be shared only by instances of the same CA.
func (c *Config) ValidateSLHProofIdentity() error {
	if !c.SLHProofActive() {
		return nil
	}
	id := c.AuthorityConfig.AuthorityID
	if id == "" || id != strings.TrimSpace(id) ||
		strings.EqualFold(id, unassignedSLHAuthorityID) {
		return errors.New("authority.authorityId is required for SLH proof v1")
	}
	return nil
}
