// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
)

// ValidateExclusiveSQLAdmin also runs during offline initialization, before
// creating a durable role that older or shared configurations cannot open.
func (c *Config) ValidateExclusiveSQLAdmin() error {
	if c == nil || c.AuthorityConfig == nil || !c.AuthorityConfig.ExclusiveSQLAdmin {
		return nil
	}
	a := c.AuthorityConfig
	if !a.EnableAdmin || c.MTC != nil || c.RAOperations != nil ||
		(a.DeploymentType != "" && a.DeploymentType != "standalone") ||
		c.DB == nil || (!strings.EqualFold(c.DB.Type, "mysql") && !strings.EqualFold(c.DB.Type, "postgresql")) ||
		c.DB.MaxOpenConns < 0 || c.DB.MaxOpenConns == 1 {
		return errors.New("exclusive SQL administration requires a standalone classical SQL authority, enableAdmin and room for a dedicated connection")
	}
	return nil
}
