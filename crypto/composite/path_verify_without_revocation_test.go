package composite

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestVerifyChainWithoutRevocation(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite path requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		fixture := newTestPath(t, profile)
		chain, err := VerifyChainWithoutRevocation(fixture.anchor, fixture.path, fixture.options)
		if err != nil || len(chain) != 3 {
			t.Fatalf("signed composite path rejected for %v: %v", profile, err)
		}
		bad := make([][]byte, len(fixture.path))
		copy(bad, fixture.path)
		bad[len(bad)-1] = bytes.Clone(bad[len(bad)-1])
		bad[len(bad)-1][len(bad[len(bad)-1])-1] ^= 1
		if _, err := VerifyChainWithoutRevocation(fixture.anchor, bad, fixture.options); err == nil {
			t.Fatal("tampered composite leaf accepted")
		}
	}
	forbidden := newTestPathWithDNS(t, MLDSA44Ed25519,
		[]string{"example.test"}, []string{"other.test"})
	if _, err := VerifyChainWithoutRevocation(forbidden.anchor,
		forbidden.path, forbidden.options); err == nil {
		t.Fatal("forbidden composite DNS name accepted")
	}
}
