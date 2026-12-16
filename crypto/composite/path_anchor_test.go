package composite

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestValidateCompositeTrustAnchor(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		fixture := newTestPath(t, profile)
		root, err := ValidateTrustAnchor(fixture.anchor, fixture.options.Time,
			fixture.options.DERLimits)
		if err != nil || root.Profile() != profile {
			t.Fatalf("valid root rejected: %v", err)
		}
		bad := append([]byte(nil), fixture.anchor...)
		bad[len(bad)-1] ^= 1
		if _, err := ValidateTrustAnchor(bad, fixture.options.Time,
			fixture.options.DERLimits); err == nil {
			t.Fatal("root with invalid signature accepted")
		}
		if _, err := ValidateTrustAnchor(fixture.path[1], fixture.options.Time,
			fixture.options.DERLimits); err == nil {
			t.Fatal("leaf accepted as trust anchor")
		}
	}
}
