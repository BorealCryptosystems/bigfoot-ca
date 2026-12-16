package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func testAuthorityPair(t *testing.T, issuerName []byte, serial byte) []byte {
	t.Helper()
	encoded, err := sequence(
		wrapDER(0xa1, wrapDER(0xa4, issuerName)),
		wrapDER(0x82, []byte{serial}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func testCRLWithAuthorityPair(t *testing.T, encoded, authority []byte,
	issuer *PrivateKey, limits DERLimits,
) []byte {
	t.Helper()
	list, err := ParseRevocationList(encoded, limits)
	if err != nil {
		t.Fatal(err)
	}
	parts, err := splitSequence(list.TBS())
	if err != nil || len(parts) < 6 || parts[len(parts)-1].tag != 0xa0 {
		t.Fatal(err)
	}
	extensions := list.Extensions()
	items := make([]pkix.Extension, 0, len(extensions))
	for _, extension := range extensions {
		var oid asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(extension.OID, &oid); err != nil || len(rest) != 0 {
			t.Fatal(err)
		}
		value := extension.Value
		if bytes.Equal(extension.OID, pathAuthorityKeyIDOID) {
			value = authority
		}
		items = append(items, pkix.Extension{Id: oid, Critical: extension.Critical, Value: value})
	}
	extensionDER, err := marshalExtensions(items, limits)
	if err != nil {
		t.Fatal(err)
	}
	fields := make([][]byte, 0, len(parts))
	for _, part := range parts[:len(parts)-1] {
		fields = append(fields, part.full)
	}
	fields = append(fields, wrapDER(0xa0, extensionDER))
	tbs, err := sequence(fields...)
	if err != nil {
		t.Fatal(err)
	}
	result, err := MarshalRevocationList(tbs, issuer, limits)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestAuthorityKeyFormsAndMalformedPairs(t *testing.T) {
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 100}
	issuerName, err := asn1.Marshal(pkix.Name{CommonName: "root"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	parent := pathCertificate{
		issuer: issuerName, serial: []byte{0x02, 0x01, 0x02},
		subjectKeyID: []byte{1, 2, 3},
	}
	pair := testAuthorityPair(t, issuerName, 2)
	fields, err := splitSequence(pair)
	if err != nil {
		t.Fatal(err)
	}
	both, err := sequence(wrapDER(0x80, parent.subjectKeyID), fields[0].full, fields[1].full)
	if err != nil {
		t.Fatal(err)
	}
	key, err := readPathAuthorityKey(both, limits)
	if err != nil || !key.matches(parent) {
		t.Fatalf("matching combined AKI refused: %v", err)
	}
	for _, bad := range [][][]byte{
		{fields[0].full},
		{fields[1].full},
		{fields[1].full, fields[0].full},
		{fields[0].full, fields[0].full, fields[1].full},
		{fields[0].full, wrapDER(0x82, []byte{0x00, 0x02})},
	} {
		encoded, err := sequence(bad...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readPathAuthorityKey(encoded, limits); !errors.Is(err, ErrChain) {
			t.Fatalf("malformed AKI accepted %x: %v", encoded, err)
		}
	}
	wrong, err := sequence(wrapDER(0x80, []byte{9}), fields[0].full, fields[1].full)
	if err != nil {
		t.Fatal(err)
	}
	key, err = readPathAuthorityKey(wrong, limits)
	if err != nil || key.matches(parent) {
		t.Fatalf("contradictory AKI components accepted: %v", err)
	}
}

func TestAuthorityIssuerSerialBindsSignedPathAndCRL(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(profileName(profile), func(t *testing.T) {
			fixture := newTestPath(t, profile)
			makeLeaf := func(serial byte) []byte {
				t.Helper()
				key, err := Generate(profile)
				if err != nil {
					t.Fatal(err)
				}
				leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
					SerialNumber: big.NewInt(3),
					Subject:      pkix.Name{CommonName: "AKI pair leaf"},
					NotBefore:    fixture.options.Time.Add(-time.Hour),
					NotAfter:     fixture.options.Time.Add(time.Hour),
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					ExtraExtensions: []pkix.Extension{{
						Id:    asn1.ObjectIdentifier{2, 5, 29, 35},
						Value: testAuthorityPair(t, fixture.root.SubjectDER(), serial),
					}},
				}, fixture.intermediate, mustPublic(t, key), fixture.intermediateKey,
					fixture.options.DERLimits)
				if err != nil {
					t.Fatal(err)
				}
				return leaf
			}
			fixture.path[1] = makeLeaf(2)
			fixture.crls[1] = testCRLWithAuthorityPair(t, fixture.crls[1],
				testAuthorityPair(t, fixture.root.SubjectDER(), 2),
				fixture.intermediateKey, fixture.options.DERLimits)
			if _, err := VerifyChain(fixture.anchor, fixture.path,
				fixture.crls, fixture.options); err != nil {
				t.Fatalf("valid issuer/serial pair rejected: %v", err)
			}
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options); err != nil {
				t.Fatalf("structured verifier rejected valid pair: %v", err)
			}
			goodLeaf := fixture.path[1]
			fixture.path[1] = makeLeaf(9)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("wrong certificate AKI serial accepted: %v", err)
			}
			fixture.path[1] = goodLeaf
			fixture.crls[1] = testCRLWithAuthorityPair(t, fixture.crls[1],
				testAuthorityPair(t, fixture.root.SubjectDER(), 9),
				fixture.intermediateKey, fixture.options.DERLimits)
			if _, err := VerifyChainWithRevocation(fixture.anchor, fixture.path,
				directTestEvidence(fixture.crls), fixture.options); !errors.Is(err, ErrChain) {
				t.Fatalf("wrong CRL AKI serial accepted: %v", err)
			}
		})
	}
}
