//go:build !go1.27

package composite

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestDERUnavailableWithoutMLDSA(t *testing.T) {
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 100}
	checks := []func() error{
		func() error { _, err := MarshalPKCS8PrivateKey(nil, limits); return err },
		func() error { _, err := ParsePKCS8PrivateKey(nil, limits); return err },
		func() error { _, err := MarshalSubjectPublicKeyInfo(nil, limits); return err },
		func() error { _, err := ParseSubjectPublicKeyInfo(nil, limits); return err },
		func() error { _, err := MarshalCertificateRequest(nil, nil, limits); return err },
		func() error { _, err := CreateCertificateRequest(nil, nil, limits); return err },
		func() error { _, err := ParseCertificateRequest(nil, limits); return err },
		func() error { _, err := MarshalCertificate(nil, nil, limits); return err },
		func() error { _, err := CreateCertificate(nil, nil, nil, nil, limits); return err },
		func() error { _, err := CreateCertificateFromIssuer(nil, nil, nil, nil, limits); return err },
		func() error { _, err := ParseCertificate(nil, limits); return err },
		func() error { _, err := MarshalRevocationList(nil, nil, limits); return err },
		func() error { _, err := CreateRevocationList(nil, nil, nil, limits); return err },
		func() error { _, err := CreateRevocationListFromIssuer(nil, nil, nil, limits); return err },
		func() error { _, err := ParseRevocationList(nil, limits); return err },
	}
	for i, check := range checks {
		var unavailable *capability.Error
		if err := check(); !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
			t.Fatalf("DER operation %d did not return toolchain refusal: %v", i, err)
		}
	}
}
