// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"

	"github.com/google/uuid"
)

// ErrMTCAuthorityID reports a missing or noncanonical logical MTC authority
// identity. Its fixed message is safe for public configuration diagnostics.
var ErrMTCAuthorityID = errors.New("mtc requires authority.authorityId to be a nonzero canonical UUID")

// ValidateMTCAuthorityID checks the logical authority identity independently
// of the MTC protocol's CA ID and the physical journal's domain. It neither
// generates an identifier nor opens or modifies a store. Non-MTC configurations
// retain their existing authority-ID contract.
func (c *Config) ValidateMTCAuthorityID() error {
	if c == nil {
		return errors.New("MTC authority configuration is unavailable")
	}
	if c.MTC == nil {
		return nil
	}
	if c.AuthorityConfig == nil {
		return ErrMTCAuthorityID
	}
	raw := c.AuthorityConfig.AuthorityID
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil || id.String() != raw {
		return ErrMTCAuthorityID
	}
	return nil
}
