package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCompositeConfigurationProviderGate(t *testing.T) {
	profiles := []string{
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	}
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.json")
			data := []byte(`{"authority":{"x509Profile":"` + profile + `"}}`)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfiguration(path)
			if mldsa.Supported {
				if err != nil {
					t.Fatalf("local composite configuration refused: %v", err)
				}
			} else {
				assertCompositeRefusal(t, err, capability.ToolchainCode)
			}
			for _, casType := range []string{cas.SoftCAS, cas.StepCAS, cas.CloudCAS, cas.VaultCAS} {
				cfg := &Config{
					SkipValidation: true,
					AuthorityConfig: &AuthConfig{
						X509Profile: profile,
						Options:     &cas.Options{Type: casType},
					},
				}
				err := cfg.Validate()
				switch {
				case !mldsa.Supported:
					assertCompositeRefusal(t, err, capability.ToolchainCode)
				case casType != cas.SoftCAS:
					assertCompositeRefusal(t, err, capability.ProviderUnknownCode)
				case err != nil:
					t.Fatalf("local composite CAS refused: %v", err)
				}
			}
		})
	}
}

func TestCompositeExternalCASRejectedWhileLoadingConfiguration(t *testing.T) {
	const secretMarker = "credential-marker-must-not-appear"
	for _, profile := range []string{
		"id-MLDSA44-Ed25519-SHA512",
		"id-MLDSA65-ECDSA-P256-SHA512",
		"id-MLDSA87-ECDSA-P384-SHA512",
	} {
		for _, casType := range []string{cas.StepCAS, cas.CloudCAS, cas.VaultCAS} {
			t.Run(profile+"/"+casType, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "ca.json")
				data := []byte(`{"authority":{"x509Profile":"` + profile + `","type":"` + casType + `","certificateAuthority":"https://` + secretMarker + `.invalid"}}`)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				_, err := LoadConfiguration(path)
				if mldsa.Supported {
					assertCompositeRefusal(t, err, capability.ProviderUnknownCode)
				} else {
					assertCompositeRefusal(t, err, capability.ToolchainCode)
				}
				if strings.Contains(err.Error(), secretMarker) {
					t.Fatalf("provider refusal disclosed endpoint marker: %v", err)
				}
			})
		}
	}
}

func assertCompositeRefusal(t *testing.T, err error, want string) {
	t.Helper()
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != want {
		t.Fatalf("composite configuration = %v, want %s", err, want)
	}
}
