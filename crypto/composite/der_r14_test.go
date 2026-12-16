package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func hasDERExtension(extensions []DERExtension, oid []byte) bool {
	for _, extension := range extensions {
		if bytes.Equal(extension.OID, oid) {
			return true
		}
	}
	return false
}

func containsTypedOID(der, oid []byte) bool {
	for len(der) != 0 {
		element, rest, err := readElement(der)
		if err != nil {
			return false
		}
		if element.tag == 0x30 {
			fields, err := splitSequence(element.full)
			if err == nil && len(fields) >= 2 && bytes.Equal(fields[0].full, oid) {
				return true
			}
		}
		if element.tag&0x20 != 0 && containsTypedOID(element.value, oid) {
			return true
		}
		der = rest
	}
	return false
}

func TestMaximumFaithfulOIDInSignedFields(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	maximum := int(^uint(0) >> 1)
	oid := asn1.ObjectIdentifier{2, maximum - 80, 85, 29, 32, 0}
	want := fuzzOIDDER(oid)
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
				t.Fatal(err)
			}
			parsed, err := ParseCertificate(der, testDERLimits)
			if err != nil || parsed.VerifySignature(public) != nil {
				t.Fatalf("certificate round trip: %v", err)
			}
			found := false
			switch name {
			case "policy", "extended usage":
				extensionOID := []byte{0x06, 0x03, 0x55, 0x1d, 0x20}
				if name == "extended usage" {
					extensionOID[4] = 0x25
				}
				for _, extension := range parsed.Extensions() {
					if !bytes.Equal(extension.OID, extensionOID) {
						continue
					}
					items, err := splitSequence(extension.Value)
					if err != nil || len(items) != 1 {
						t.Fatalf("OID extension structure: %v", err)
					}
					if name == "policy" {
						fields, err := splitSequence(items[0].full)
						if err != nil || len(fields) == 0 {
							t.Fatalf("policy structure: %v", err)
						}
						found = bytes.Equal(fields[0].full, want)
					} else {
						found = bytes.Equal(items[0].full, want)
					}
				}
			case "extension":
				found = hasDERExtension(parsed.Extensions(), want)
			case "name":
				found = containsTypedOID(parsed.SubjectDER(), want)
			}
			if !found {
				t.Fatal("OID absent from its signed certificate field")
			}
		})
	}
	for name, request := range map[string]*x509.CertificateRequest{
		"outer attribute": {
			Subject: pkix.Name{CommonName: "large OID"},
			Attributes: []pkix.AttributeTypeAndValueSET{{Type: oid, Value: [][]pkix.AttributeTypeAndValue{{{
				Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "value",
			}}}}},
		},
		"nested attribute": {
			Subject: pkix.Name{CommonName: "large OID"},
			Attributes: []pkix.AttributeTypeAndValueSET{{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: [][]pkix.AttributeTypeAndValue{{{
				Type: oid, Value: "value",
			}}}}},
		},
		"generated extensionRequest": {
			Subject:         pkix.Name{CommonName: "large OID"},
			ExtraExtensions: []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}},
		},
		"explicit extensionRequest": {
			Subject: pkix.Name{CommonName: "large OID"},
			Attributes: []pkix.AttributeTypeAndValueSET{{
				Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14},
				Value: [][]pkix.AttributeTypeAndValue{{{Type: oid, Value: []byte{0x05, 0x00}}}},
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			der, err := CreateCertificateRequest(request, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseCertificateRequest(der, testDERLimits)
			if err != nil || parsed.VerifySignature(public) != nil {
				t.Fatalf("CSR round trip: %v", err)
			}
			found := false
			switch name {
			case "outer attribute":
				for _, attribute := range parsed.Attributes() {
					found = found || bytes.Equal(attribute.OID, want)
				}
			case "nested attribute":
				for _, attribute := range parsed.Attributes() {
					for _, value := range attribute.Values {
						found = found || containsTypedOID(value, want)
					}
				}
			default:
				found = hasDERExtension(parsed.Extensions(), want)
			}
			if !found {
				t.Fatal("OID absent from its signed CSR field")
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
	for name, list := range map[string]*x509.RevocationList{
		"list extension": {
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}},
		},
		"entry extension": {
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{{
				SerialNumber: big.NewInt(2), RevocationTime: now,
				ExtraExtensions: []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}},
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			der, err := CreateRevocationList(list, issuer, key, testDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseRevocationList(der, testDERLimits)
			if err != nil || parsed.VerifySignature(public) != nil {
				t.Fatalf("CRL round trip: %v", err)
			}
			found := hasDERExtension(parsed.Extensions(), want)
			if name == "entry extension" {
				entries := parsed.RevokedEntries()
				found = len(entries) == 1 && hasDERExtension(entries[0].Extensions, want)
			}
			if !found {
				t.Fatal("OID absent from its signed CRL field")
			}
		})
	}
}
