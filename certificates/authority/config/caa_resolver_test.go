// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func TestCAAResolverRequiresExplicitAddressOnlyWhenEnabled(t *testing.T) {
	for _, test := range []struct {
		name       string
		identities []string
		resolver   string
		wantError  bool
	}{
		{name: "private default"},
		{name: "enabled without resolver", identities: []string{"ca.example"}, wantError: true},
		{name: "enabled with resolver", identities: []string{"ca.example"}, resolver: "192.0.2.53:53"},
		{name: "IPv6 resolver", identities: []string{"ca.example"}, resolver: "[2001:db8::53]:5353"},
		{name: "implicit hostname", identities: []string{"ca.example"}, resolver: "dns.example:53", wantError: true},
		{name: "zero port", identities: []string{"ca.example"}, resolver: "192.0.2.53:0", wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{
				CAAResolver: test.resolver,
				AuthorityConfig: &AuthConfig{
					Provisioners: provisioner.List{&provisioner.ACME{
						CaaIdentities: test.identities,
					}},
				},
			}
			err := cfg.validateCAAResolver()
			if (err != nil) != test.wantError {
				t.Fatalf("validateCAAResolver() error = %v, wantError = %t", err, test.wantError)
			}
		})
	}
}
