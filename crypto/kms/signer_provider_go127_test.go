//go:build go1.27 && !noawskms && !nocloudkms

package kms_test

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/awskms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/cloudkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestUnverifiedMLDSAProvidersRefuseBeforeClientUse(t *testing.T) {
	for _, provider := range []struct {
		name    string
		manager kms.KeyManager
	}{
		{"awskms", &awskms.KMS{}},
		{"cloudkms", &cloudkms.CloudKMS{}},
	} {
		t.Run(provider.name, func(t *testing.T) {
			for _, algorithm := range []apiv1.SignatureAlgorithm{
				apiv1.MLDSA44,
				apiv1.MLDSA65,
				apiv1.MLDSA87,
			} {
				_, err := provider.manager.CreateKey(&apiv1.CreateKeyRequest{
					Name:               "unverified-key",
					SignatureAlgorithm: algorithm,
				})
				assertProviderNotVerified(t, err)
			}
			key, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				t.Fatal(err)
			}
			signer, err := kms.CreateSignerForPublicKey(provider.manager,
				&apiv1.CreateSignerRequest{SigningKey: "unverified-key"}, key.Public())
			if signer != nil {
				t.Fatal("unverified provider returned a signer")
			}
			assertProviderNotVerified(t, err)
		})
	}
}

func assertProviderNotVerified(t *testing.T, err error) {
	t.Helper()
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ProviderUnknownCode {
		t.Fatalf("expected provider_not_verified, got %v", err)
	}
}
