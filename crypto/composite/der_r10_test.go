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

func TestSecondOIDArcOverflowRejected(t *testing.T) {
	maximum := int(^uint(0) >> 1)
	oid := asn1.ObjectIdentifier{2, maximum, 85, 29, 32, 0}
	if _, err := oidContentLength(oid, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("overflowing first subidentifier accepted: %v", err)
	}
	if _, err := oidContentLength(asn1.ObjectIdentifier{2, maximum - 80, 3}, testDERLimits); err != nil {
		t.Fatalf("non-overflowing second arc rejected: %v", err)
	}
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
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
		"unknown usage": func(cert *x509.Certificate) {
			cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oid}
		},
		"extra extension": func(cert *x509.Certificate) {
			cert.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}}
		},
		"extra name": func(cert *x509.Certificate) {
			cert.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oid, Value: "overflow"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert := *policyTestCertificate(now)
			change(&cert)
			if _, err := CreateCertificate(&cert, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("overflowing OID accepted: %v", err)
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
			request := &x509.CertificateRequest{Attributes: []pkix.AttributeTypeAndValueSET{attribute}}
			if _, err := CreateCertificateRequest(request, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("overflowing CSR OID accepted: %v", err)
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
	list := &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: oid, Value: []byte{0x05, 0x00}}},
	}
	if _, err := CreateRevocationList(list, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("overflowing CRL extension OID accepted: %v", err)
	}
}

func TestRequiredCertificateAndCRLDates(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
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
		"zero begin": func(cert *x509.Certificate) { cert.NotBefore = time.Time{} },
		"zero end":   func(cert *x509.Certificate) { cert.NotAfter = time.Time{} },
		"inverted":   func(cert *x509.Certificate) { cert.NotAfter = cert.NotBefore.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			cert := *policyTestCertificate(now)
			change(&cert)
			if _, err := CreateCertificate(&cert, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("invalid certificate validity accepted: %v", err)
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
	for name, change := range map[string]func(*x509.RevocationList){
		"zero thisUpdate": func(list *x509.RevocationList) { list.ThisUpdate = time.Time{} },
		"zero nextUpdate": func(list *x509.RevocationList) { list.NextUpdate = time.Time{} },
		"inverted":        func(list *x509.RevocationList) { list.NextUpdate = list.ThisUpdate.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
			change(list)
			if _, err := CreateRevocationList(list, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("invalid CRL update dates accepted: %v", err)
			}
		})
	}
}

func TestRawRequiredDatesRefusedBeforeSignature(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	certDER, err := CreateCertificate(policyTestCertificate(now), nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	signedCert, err := parseSignedDER(certDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	certFields, err := splitSequence(signedCert.tbs)
	if err != nil {
		t.Fatal(err)
	}
	zeroDate, err := asn1.Marshal(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	validEnd, err := asn1.Marshal(now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	validity, err := boundedSequence(testDERLimits, zeroDate, validEnd)
	if err != nil {
		t.Fatal(err)
	}
	certParts := make([][]byte, len(certFields))
	for i, field := range certFields {
		certParts[i] = field.full
	}
	certParts[4] = validity
	badCertTBS, err := boundedSequence(testDERLimits, certParts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalCertificate(badCertTBS, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("raw certificate with zero date accepted: %v", err)
	}
	badCertDER, err := signTBS(badCertTBS, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCertificate(badCertDER, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("signed certificate with zero date parsed: %v", err)
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, issuer, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	signedCRL, err := parseSignedDER(crlDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	crlFields, err := splitSequence(signedCRL.tbs)
	if err != nil {
		t.Fatal(err)
	}
	crlParts := make([][]byte, len(crlFields))
	for i, field := range crlFields {
		crlParts[i] = field.full
	}
	crlParts[3] = zeroDate
	badCRLTBS, err := boundedSequence(testDERLimits, crlParts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalRevocationList(badCRLTBS, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("raw CRL with zero date accepted: %v", err)
	}
	badCRLDER, err := signTBS(badCRLTBS, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRevocationList(badCRLDER, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("signed CRL with zero date parsed: %v", err)
	}
}
