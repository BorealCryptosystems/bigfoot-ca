package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestVerifyCompositeIssuingDistributionPoint(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	now := fixture.options.Time
	const location = "https://ca.example.test/1.0/crl"
	type fullName struct {
		Names []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type issuingPoint struct {
		Name fullName `asn1:"optional,tag:0"`
	}
	idp, err := asn1.Marshal(issuingPoint{
		Name: fullName{Names: []asn1.RawValue{{Class: 2, Tag: 6, Bytes: []byte(location)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(7),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: idp,
		}},
	}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.crls[1] = list
	issueLeaf := func(points []string) []byte {
		t.Helper()
		key, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "path leaf"},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			CRLDistributionPoints: points,
		}, fixture.intermediate, mustPublic(t, key), fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	fixture.path[1] = issueLeaf([]string{location})
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("matching issuing distribution point refused: %v, DER %x", err, idp)
	}
	for _, points := range [][]string{nil, {"https://other.example.test/1.0/crl"}} {
		fixture.path[1] = issueLeaf(points)
		if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
			t.Fatalf("unmatched issuing distribution point accepted: %v", err)
		}
	}
}
