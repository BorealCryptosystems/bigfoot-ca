// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"

	"github.com/google/uuid"
)

// HasIssuerPlan distinguishes an explicit selection from a legacy CA. Even
// an empty or malformed selection must be refused, never silently ignored.
func (c *Config) HasIssuerPlan() bool {
	return c != nil && (c.Issuers != nil || c.IssuerBindings != nil)
}

// ConfiguredIssuerPlan validates the current in-memory configuration without
// opening a store or a key. The explicit selection needs an independent TLS
// leaf and a stable authority identity, not a second CA signing key. This
// method does not activate a revision or establish trust in a database.
func (c *Config) ConfiguredIssuerPlan() (*IssuerPlan, error) {
	if !c.HasIssuerPlan() || c.AuthorityConfig == nil || c.DB == nil || !c.CRL.IsEnabled() ||
		c.ServiceTLS == nil || c.ServiceTLS.Cert == "" || c.ServiceTLS.Key == "" || c.ServiceTLS.Root == "" {
		return nil, ErrIssuerPlan
	}
	id, err := uuid.Parse(c.AuthorityConfig.AuthorityID)
	if err != nil || id == uuid.Nil || id.String() != c.AuthorityConfig.AuthorityID {
		return nil, ErrIssuerPlan
	}
	encoded, err := json.Marshal(c)
	if err != nil || len(encoded) > MaxConfigurationFileSize {
		return nil, ErrIssuerPlan
	}
	return ParseIssuerPlan(encoded, c.loadedFromFilepath, IssuerInputs{})
}
