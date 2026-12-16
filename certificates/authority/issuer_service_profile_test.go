package authority

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestEffectiveCASProfileRefusesLinkedRASelection(t *testing.T) {
	for _, profile := range []string{
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	} {
		for _, service := range []casapi.Type{casapi.StepCAS, casapi.CloudCAS, casapi.VaultCAS} {
			err := validateEffectiveCASProfile(profile, casapi.Options{Type: string(service)})
			var unavailable *capability.Error
			if !errors.As(err, &unavailable) || unavailable.Code != capability.ProviderUnknownCode {
				t.Errorf("%s with %s: want provider refusal, got %v", profile, service, err)
			}
		}
		for _, service := range []casapi.Type{casapi.DefaultCAS, casapi.SoftCAS} {
			if err := validateEffectiveCASProfile(profile, casapi.Options{Type: string(service)}); err != nil {
				t.Errorf("%s with local service %s: %v", profile, service, err)
			}
		}
	}
	for _, profile := range []string{"", "classic"} {
		for _, service := range []casapi.Type{casapi.StepCAS, casapi.CloudCAS, casapi.VaultCAS} {
			if err := validateEffectiveCASProfile(profile, casapi.Options{Type: string(service)}); err != nil {
				t.Errorf("classic service %s behavior changed: %v", service, err)
			}
		}
	}
}

func TestCompositeInjectedIssuerServiceRefused(t *testing.T) {
	for _, profile := range []string{
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	} {
		a := &Authority{
			config:        &config.Config{AuthorityConfig: &config.AuthConfig{X509Profile: profile}},
			x509CAService: &softcas.SoftCAS{},
		}
		err := a.validateIssuerServiceOption()
		var unavailable *capability.Error
		if !errors.As(err, &unavailable) || unavailable.Code != capability.ProviderUnknownCode {
			t.Errorf("%s injected service = %v, want provider refusal", profile, err)
		}
	}
	for _, profile := range []string{"", "classic"} {
		a := &Authority{
			config:        &config.Config{AuthorityConfig: &config.AuthConfig{X509Profile: profile}},
			x509CAService: &softcas.SoftCAS{},
		}
		if err := a.validateIssuerServiceOption(); err != nil {
			t.Errorf("classic injected service changed: %v", err)
		}
	}
}
