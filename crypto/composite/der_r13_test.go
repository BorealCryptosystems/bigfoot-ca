package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestFuzzOIDDERIndependentAtBoundary(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("fixed DER fixture uses 64-bit int")
	}
	maximum := int(^uint(0) >> 1)
	faithful := fuzzOIDDER(asn1.ObjectIdentifier{2, maximum - 80, 85, 29, 32, 0})
	if hex.EncodeToString(faithful) != "060dffffffffffffffff7f551d2000" {
		t.Fatalf("test oracle disagrees at last faithful value: %x", faithful)
	}
	for second, want := range map[int]string{
		maximum - 79: "060e81808080808080808000551d2000",
		maximum:      "060e8180808080808080804f551d2000",
	} {
		encoded := fuzzOIDDER(asn1.ObjectIdentifier{2, second, 85, 29, 32, 0})
		if hex.EncodeToString(encoded) != want {
			t.Fatalf("test oracle encoded overflowing OID as %x, want %s", encoded, want)
		}
	}
}

func TestMaximumFaithfulSecondOIDArcEndToEnd(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	second := int(^uint(0)>>1) - 80
	oid := asn1.ObjectIdentifier{2, second, 85, 29, 32, 0}
	expected := fuzzOIDDER(oid)
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for name, change := range map[string]func(*x509.Certificate){
		"policy": func(cert *x509.Certificate) {
			cert.PolicyIdentifiers = []asn1.ObjectIdentifier{oid}
		},
		"extended usage": func(cert *x509.Certificate) {
			cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oid}
		},
		"extension": func(cert *x509.Certificate) {
			cert.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}}
		},
		"name": func(cert *x509.Certificate) {
			cert.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oid, Value: "large OID"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert := *policyTestCertificate(now)
			change(&cert)
			der, err := CreateCertificate(&cert, nil, public, key, testDERLimits)
			if err != nil {
				t.Fatalf("valid large OID refused: %v", err)
			}
			parsed, err := ParseCertificate(der, testDERLimits)
			if err != nil || parsed.VerifySignature(public) != nil {
				t.Fatalf("certificate round trip: %v", err)
			}
			if !bytes.Contains(parsed.TBS(), expected) {
				t.Fatal("signed TBS omits the complete large OID")
			}
		})
	}
	for name, attribute := range map[string]pkix.AttributeTypeAndValueSET{
		"outer CSR attribute": {Type: oid, Value: [][]pkix.AttributeTypeAndValue{{{
			Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "value",
		}}}},
		"nested CSR attribute": {Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: [][]pkix.AttributeTypeAndValue{{{
			Type: oid, Value: "value",
		}}}},
	} {
		t.Run(name, func(t *testing.T) {
			der, err := CreateCertificateRequest(&x509.CertificateRequest{
				Subject:    pkix.Name{CommonName: "large OID"},
				Attributes: []pkix.AttributeTypeAndValueSET{attribute},
			}, key, testDERLimits)
			if err != nil {
				t.Fatalf("valid large CSR OID refused: %v", err)
			}
			parsed, err := ParseCertificateRequest(der, testDERLimits)
			if err != nil || parsed.VerifySignature(public) != nil {
				t.Fatalf("CSR round trip: %v", err)
			}
			if !bytes.Contains(parsed.TBS(), expected) {
				t.Fatal("signed CSR omits the complete large OID")
			}
		})
	}
	issuerDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	listDER, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}},
	}, issuer, key, testDERLimits)
	if err != nil {
		t.Fatalf("valid large CRL OID refused: %v", err)
	}
	parsed, err := ParseRevocationList(listDER, testDERLimits)
	if err != nil || parsed.VerifySignature(public) != nil {
		t.Fatalf("CRL round trip: %v", err)
	}
	if !bytes.Contains(parsed.TBS(), expected) {
		t.Fatal("signed CRL omits the complete large OID")
	}
}
