// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"net"
	"strconv"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// validateCAAResolver keeps existing private ACME configurations unchanged.
// Once an ACME provisioner advertises a CAA identity, the CA must have one
// explicit DNS destination. A numeric address avoids an implicit bootstrap
// lookup through an unrelated system resolver.
func (c *Config) validateCAAResolver() error {
	if c == nil || c.AuthorityConfig == nil {
		return nil
	}
	active := false
	for _, item := range c.AuthorityConfig.Provisioners {
		if acmeProvisioner, ok := item.(*provisioner.ACME); ok &&
			len(acmeProvisioner.CaaIdentities) > 0 {
			active = true
			break
		}
	}
	if c.CAAResolver == "" {
		if active {
			return errors.New("caaResolver is required when caaIdentities is configured")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(c.CAAResolver)
	if err != nil || net.ParseIP(host) == nil {
		return errors.New("caaResolver must be a numeric IP address and port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errors.New("caaResolver has an invalid port")
	}
	return nil
}
