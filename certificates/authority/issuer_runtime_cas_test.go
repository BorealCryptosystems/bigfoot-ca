// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/vaultcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// This is configuration validation, without invoking any provider or simulating
// a CAS response. The concrete provider values exercise service selection.
func TestIssuerRuntimeCASSelection(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, kind := range []string{"softcas", "stepcas", "cloudcas", "vaultcas"} {
			name := kind
			if managed {
				name += "-managed"
			}
			t.Run(name, func(t *testing.T) {
				a := &Authority{
					config: &config.Config{
						AuthorityConfig: &config.AuthConfig{
							Options: &casapi.Options{Type: kind},
						},
					},
				}
				if managed {
					a.issuerRuntime = &IssuerRuntime{owner: &runtimeOwner{}}
				}
				err := a.validateIssuerServiceOption()
				if !managed || kind == "softcas" {
					if err != nil {
						t.Fatal(err)
					}
				} else {
					var refused *capability.Error
					if !errors.As(err, &refused) {
						t.Fatalf("external service accepted: %v", err)
					}
				}
			})
		}
	}
	for _, tc := range []struct {
		name    string
		service casapi.CertificateAuthorityService
		allowed bool
	}{
		{"software", &softcas.SoftCAS{}, true},
		{"typed-nil", (*softcas.SoftCAS)(nil), false},
		{"external", &vaultcas.VaultCAS{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Authority{
				config:        &config.Config{AuthorityConfig: &config.AuthConfig{}},
				issuerRuntime: &IssuerRuntime{owner: &runtimeOwner{}},
				x509CAService: tc.service,
			}
			err := a.validateIssuerServiceOption()
			if (err == nil) != tc.allowed {
				t.Fatalf("provider selection: %v", err)
			}
		})
	}
	t.Run("linked-config", func(t *testing.T) {
		a := &Authority{
			config:        &config.Config{AuthorityConfig: &config.AuthConfig{}},
			issuerRuntime: &IssuerRuntime{owner: &runtimeOwner{}},
			linkedCAToken: "synthetic-unusable-configuration-marker",
		}
		if err := a.validateIssuerServiceOption(); err == nil {
			t.Fatal("linked configuration accepted with managed issuers")
		}
	})
}
