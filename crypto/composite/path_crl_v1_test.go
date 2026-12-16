package composite

import (
	"bytes"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func pathSignV1CRL(t *testing.T, v2 []byte, issuer *PrivateKey) []byte {
	t.Helper()
	list, err := ParseRevocationList(v2, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parts, err := splitSequence(list.TBS())
	if err != nil || len(parts) < 5 || parts[0].tag != 0x02 {
		t.Fatal("v2 fixture is malformed")
	}
	var body []byte
	for _, part := range parts[1:] {
		if part.tag != 0xa0 {
			body = append(body, part.full...)
		}
	}
	encoded, err := MarshalRevocationList(wrapDER(0x30, body), issuer, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRevocationList(encoded, testDERLimits)
	if err != nil || len(parsed.Extensions()) != 0 {
		t.Fatalf("version 1 CRL did not parse: %v", err)
	}
	if !bytes.Equal(parsed.IssuerDER(), parts[2].full) {
		t.Fatal("version 1 CRL issuer accessor selected the wrong field")
	}
	thisUpdate, nextUpdate := parsed.UpdateDER()
	if !bytes.Equal(thisUpdate, parts[3].full) || !bytes.Equal(nextUpdate, parts[4].full) {
		t.Fatal("version 1 CRL update accessors selected the wrong fields")
	}
	return encoded
}

func TestVerifyCompositeCompleteV1CRLs(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	v2CRLs := fixture.crls
	fixture.crls = [][]byte{
		pathSignV1CRL(t, v2CRLs[0], fixture.rootKey),
		pathSignV1CRL(t, v2CRLs[1], fixture.intermediateKey),
	}
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("complete v1 CRLs refused: %v", err)
	}
	wrongKey, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	wrongCRL := pathSignV1CRL(t, v2CRLs[1], wrongKey)
	if _, err := VerifyChain(fixture.anchor, fixture.path,
		[][]byte{fixture.crls[0], wrongCRL}, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("v1 CRL signed by a different key accepted: %v", err)
	}
	revokedV2, err := CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(4),
		ThisUpdate: fixture.options.Time.Add(-time.Minute),
		NextUpdate: fixture.options.Time.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(3), RevocationTime: fixture.options.Time.Add(-time.Minute),
		}},
	}, fixture.intermediate, fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.crls[1] = pathSignV1CRL(t, revokedV2, fixture.intermediateKey)
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("v1 CRL revoked serial accepted: %v", err)
	}
}

func TestVersionOneCRLRejectsExtensions(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	list, err := ParseRevocationList(fixture.crls[0], testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parts, err := splitSequence(list.TBS())
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	for _, part := range parts[1:] {
		body = append(body, part.full...)
	}
	if _, err := MarshalRevocationList(wrapDER(0x30, body), fixture.rootKey, testDERLimits); err == nil {
		t.Fatal("version 1 CRL with v2 extensions accepted")
	}
	var withoutNext []byte
	for _, part := range parts[1:4] {
		withoutNext = append(withoutNext, part.full...)
	}
	if _, err := MarshalRevocationList(wrapDER(0x30, withoutNext), fixture.rootKey, testDERLimits); err == nil {
		t.Fatal("version 1 CRL without nextUpdate accepted")
	}
	body = append([]byte{0x02, 0x01, 0x00}, body...)
	if _, err := MarshalRevocationList(wrapDER(0x30, body), fixture.rootKey, testDERLimits); err == nil {
		t.Fatal("explicit version zero CRL accepted")
	}
}
