package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func testRelativeCRLPoint(t *testing.T, commonName string) []byte {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	rdns, err := splitSequence(name)
	if err != nil || len(rdns) != 1 {
		t.Fatal(err)
	}
	return wrapDER(0xa0, wrapDER(0xa1, rdns[0].value))
}

func TestVerifyChainWithRelativeCRLPoint(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			point := testRelativeCRLPoint(t, "relative distribution")
			pointSequence, err := sequence(point)
			if err != nil {
				t.Fatal(err)
			}
			fixture.path[1] = testLeafWithCRLPoints(t, fixture, pointSequence)
			idp, err := sequence(point)
			if err != nil {
				t.Fatal(err)
			}
			fixture.crls[1] = testScopedCRL(t, fixture, 21, idp, false)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options); err != nil {
				t.Fatalf("relative distribution point rejected: %v", err)
			}
			wrongIDP, err := sequence(testRelativeCRLPoint(t, "other distribution"))
			if err != nil {
				t.Fatal(err)
			}
			fixture.crls[1] = testScopedCRL(t, fixture, 22, wrongIDP, false)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("mismatched relative point accepted: %v", err)
			}
		})
	}
}
