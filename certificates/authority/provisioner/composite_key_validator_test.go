package provisioner

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCompositePublicKeyValidator(t *testing.T) {
	validator := defaultPublicKeyValidator{}
	if err := validator.Valid(&x509.CertificateRequest{}); err == nil {
		t.Fatal("missing public key accepted")
	}
	if !mldsa.Supported {
		t.Skip("composite key generation requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		key, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := validator.Valid(&x509.CertificateRequest{PublicKey: public}); err != nil {
			t.Fatalf("profile %v: %v", profile, err)
		}
	}
}
