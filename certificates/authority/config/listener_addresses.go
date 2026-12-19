// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acmeorigin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

type namedListenerAddress struct {
	name    string
	address string
}

// ValidateListenerAddresses requires explicit, separate API and ACME sockets.
// Name resolution is deliberately left to bind time; a runtime collision
// fails startup rather than merging the two route surfaces.
func (c *Config) ValidateListenerAddresses() error {
	if c == nil || c.Address == "" || c.ACMEAddress == "" || c.ACMEPublicURL == "" {
		return errors.New("API and ACME listener addresses and public URL are required")
	}
	if _, err := acmeorigin.Parse(c.ACMEPublicURL); err != nil {
		return fmt.Errorf("invalid acmePublicURL: %w", err)
	}
	addresses := []namedListenerAddress{
		{"API", c.Address},
		{"ACME", c.ACMEAddress},
	}
	if c.InsecureAddress != "" && c.insecureListenerActive() {
		addresses = append(addresses, namedListenerAddress{"HTTP", c.InsecureAddress})
	}
	if c.MetricsAddress != "" {
		addresses = append(addresses, namedListenerAddress{"metrics", c.MetricsAddress})
	}
	if c.MTC != nil {
		if c.MTC.Distribution != nil {
			addresses = append(addresses, namedListenerAddress{"MTC distribution", c.MTC.Distribution.Address})
		}
		if c.MTC.Public != nil {
			addresses = append(addresses, namedListenerAddress{"MTC public", c.MTC.Public.Address})
		}
	}
	type listener struct {
		name string
		host string
		port int
	}
	parsed := make([]listener, 0, len(addresses))
	for _, address := range addresses {
		host, rawPort, splitErr := net.SplitHostPort(address.address)
		if splitErr != nil {
			return fmt.Errorf("invalid %s listener address: %w", address.name, splitErr)
		}
		port, parseErr := strconv.Atoi(rawPort)
		if parseErr != nil || port < 0 || port > 65535 {
			return fmt.Errorf("invalid %s listener port", address.name)
		}
		for _, previous := range parsed {
			if port == previous.port && port != 0 && listenerHostsOverlap(host, previous.host) {
				return fmt.Errorf("%s and %s listener addresses overlap", previous.name, address.name)
			}
		}
		parsed = append(parsed, listener{address.name, host, port})
	}
	return nil
}

func (c *Config) insecureListenerActive() bool {
	if c.CRL.IsEnabled() {
		return true
	}
	if c.AuthorityConfig != nil {
		for _, p := range c.AuthorityConfig.Provisioners {
			if p != nil && p.GetType() == provisioner.TypeSCEP {
				return true
			}
		}
	}
	return false
}

func listenerHostsOverlap(a, b string) bool {
	a = strings.TrimSuffix(strings.ToLower(a), ".")
	b = strings.TrimSuffix(strings.ToLower(b), ".")
	if a == b || isWildcardListenerHost(a) || isWildcardListenerHost(b) {
		return true
	}
	aIP := net.ParseIP(a)
	bIP := net.ParseIP(b)
	return aIP != nil && bIP != nil && aIP.Equal(bIP)
}

func isWildcardListenerHost(host string) bool {
	return host == "" || host == "0.0.0.0" || host == "::"
}
