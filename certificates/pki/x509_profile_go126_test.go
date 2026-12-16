//go:build !go1.27

package pki

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

func TestPKIMLDSARequiresGo127(t *testing.T) {
	for _, profile := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(profile, func(t *testing.T) {
			p, err := New(apiv1.Options{
				Type: apiv1.SoftCAS, IsCreator: true,
			}, WithHelm(), WithX509Profile(profile))
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.GenerateRootCertificate("test", "test", "test", nil)
			var capabilityErr *capability.Error
			if !errors.As(err, &capabilityErr) || capabilityErr.Code != capability.ToolchainCode {
				t.Fatalf("root refusal = %v, want Go toolchain refusal", err)
			}
			if len(p.Files) != 0 {
				t.Fatal("rejected profile produced files")
			}
		})
	}
}
