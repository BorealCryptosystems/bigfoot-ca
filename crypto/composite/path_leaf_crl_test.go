package composite

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestVerifyChainWithLeafCRL(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			fixture := newTestPath(t, profile)
			if _, err := VerifyChainWithLeafCRL(fixture.anchor, fixture.path,
				fixture.crls[1], fixture.options); err != nil {
				t.Fatalf("valid leaf CRL rejected: %v", err)
			}
			if _, err := VerifyChainWithLeafCRL(fixture.anchor, fixture.path,
				fixture.crls[0], fixture.options); err == nil {
				t.Fatal("root CRL accepted as leaf CRL")
			}
			if _, err := VerifyChainWithLeafCRL(fixture.anchor, fixture.path,
				nil, fixture.options); err == nil {
				t.Fatal("missing leaf CRL accepted")
			}
			revoked, err := CreateRevocationListFromIssuer(&x509.RevocationList{
				Number:     big.NewInt(3),
				ThisUpdate: fixture.options.Time.Add(-time.Minute),
				NextUpdate: fixture.options.Time.Add(time.Hour),
				RevokedCertificateEntries: []x509.RevocationListEntry{{
					SerialNumber:   big.NewInt(3),
					RevocationTime: fixture.options.Time.Add(-time.Second),
				}},
			}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyChainWithLeafCRL(fixture.anchor, fixture.path,
				revoked, fixture.options); err == nil {
				t.Fatal("revoked leaf accepted")
			}
		})
	}
}
