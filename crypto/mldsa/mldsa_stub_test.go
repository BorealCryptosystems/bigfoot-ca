//go:build !go1.27

package mldsa

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestStubRefusalsUseSharedReason(t *testing.T) {
	tests := []struct {
		name string
		call func() error
	}{
		{"GenerateKey", func() error {
			_, err := GenerateKey(MLDSA44())
			return err
		}},
		{"NewPrivateKey", func() error {
			_, err := NewPrivateKey(MLDSA44(), nil)
			return err
		}},
		{"NewPublicKey", func() error {
			_, err := NewPublicKey(MLDSA44(), nil)
			return err
		}},
		{"NewExpandedPrivateKey", func() error {
			_, err := NewExpandedPrivateKey(MLDSA44(), nil)
			return err
		}},
		{"ExpandedSign", func() error {
			_, err := (*ExpandedPrivateKey)(nil).Sign(nil, nil, nil)
			return err
		}},
		{"ExpandedMarshalPKCS8", func() error {
			_, err := (*ExpandedPrivateKey)(nil).MarshalPKCS8()
			return err
		}},
		{"Sign", func() error {
			_, err := (*PrivateKey)(nil).Sign(nil, nil, nil)
			return err
		}},
		{"SignDeterministic", func() error {
			_, err := (*PrivateKey)(nil).SignDeterministic(nil, nil)
			return err
		}},
		{"Verify", func() error {
			return Verify(nil, nil, nil, nil)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var capabilityErr *capability.Error
			if err := tc.call(); !errors.As(err, &capabilityErr) ||
				capabilityErr.Code != capability.ToolchainCode ||
				capabilityErr.Reason != capability.ToolchainReason {
				t.Fatalf("stub refusal = %v", err)
			}
		})
	}
}
