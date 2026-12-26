// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/stretchr/testify/require"
)

// A real, activated issuer runtime must not open an external CAS through the
// embedded Authority entry point. No remote provider is started by this test.
func TestRoutedExternalCASStartupRefusal(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		for _, kind := range []string{"stepcas", "cloudcas", "vaultcas"} {
			name := kind
			if embedded {
				name += "-embedded"
			}
			t.Run(name, func(t *testing.T) {
				cfg := budgetAuthorityConfig(t)
				cfg.InsecureAddress = budgetListener(t).Addr().String()
				listener := budgetListener(t)
				id := enableBoundOrders(t, cfg, listener)
				f := activateIssuerListener(t, cfg, id)
				selected := *cfg
				authConfig := *cfg.AuthorityConfig
				selected.AuthorityConfig = &authConfig
				selected.AuthorityConfig.Options = &casapi.Options{Type: kind}
				options := []authority.Option{authority.WithConfig(&selected), authority.WithIssuerRuntime(f.service.Runtime())}
				var instance *authority.Authority
				var err error
				if embedded {
					instance, err = authority.NewEmbedded(options...)
				} else {
					instance, err = authority.New(cfg, options...)
				}
				require.Nil(t, instance)
				var refused *capability.Error
				require.ErrorAs(t, err, &refused)
				require.Equal(t, capability.ProviderUnknownCode, refused.Code)
			})
		}
	}
}
