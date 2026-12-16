//go:build !go1.27

package composite

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestChainUnavailableWithoutMLDSA(t *testing.T) {
	_, err := VerifyChain(nil, nil, nil, ChainOptions{})
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("chain verifier did not return toolchain refusal: %v", err)
	}
	_, err = VerifyChain(nil, [][]byte{{1}}, nil, ChainOptions{})
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("mismatched chain did not return toolchain refusal: %v", err)
	}
}

func TestRevocationChainUnavailableWithoutMLDSA(t *testing.T) {
	_, err := VerifyChainWithRevocation(nil, nil, nil, ChainOptions{})
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("revocation chain verifier did not return toolchain refusal: %v", err)
	}
}
