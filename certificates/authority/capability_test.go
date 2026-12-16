package authority

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestConstructorsCheckProfileAfterOptions(t *testing.T) {
	for _, constructor := range []struct {
		name string
		call func(*config.Config) error
	}{
		{"embedded", func(cfg *config.Config) error {
			_, err := NewEmbedded(WithConfig(cfg))
			return err
		}},
		{"regular", func(cfg *config.Config) error {
			base := &config.Config{SkipValidation: true}
			_, err := New(base, WithConfig(cfg))
			return err
		}},
	} {
		t.Run(constructor.name, func(t *testing.T) {
			cfg := &config.Config{SkipValidation: true,
				AuthorityConfig: &config.AuthConfig{X509Profile: "ML-DSA-65"}}
			err := constructor.call(cfg)
			if mldsa.Supported {
				var capabilityErr *capability.Error
				if errors.As(err, &capabilityErr) {
					t.Fatalf("local profile was refused: %v", err)
				}
				if err == nil {
					t.Fatal("constructor accepted incomplete CA configuration")
				}
				return
			}
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.ToolchainCode {
				t.Fatalf("constructor bypassed toolchain refusal: %v", err)
			}
		})
	}
}
