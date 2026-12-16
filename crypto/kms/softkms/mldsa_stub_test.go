//go:build !go1.27

package softkms_test

import (
	"context"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestMLDSASoftKMSUnavailableBeforeGo127(t *testing.T) {
	kms, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer kms.Close()
	for _, algorithm := range []apiv1.SignatureAlgorithm{
		apiv1.MLDSA44,
		apiv1.MLDSA65,
		apiv1.MLDSA87,
	} {
		if _, err := kms.CreateKey(&apiv1.CreateKeyRequest{SignatureAlgorithm: algorithm}); err == nil {
			t.Fatalf("%s unexpectedly available before Go 1.27", algorithm)
		}
	}
	if _, err := kms.CreateKey(&apiv1.CreateKeyRequest{
		SignatureAlgorithm: apiv1.ECDSAWithSHA256,
	}); err != nil {
		t.Fatalf("classic software key generation regressed: %v", err)
	}
}
