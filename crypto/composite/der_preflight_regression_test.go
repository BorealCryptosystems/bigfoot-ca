package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func sharedEmptyDAG(depth int) any {
	var value any = []any{}
	for i := 0; i < depth; i++ {
		value = []any{value, value}
	}
	return value
}

func TestAliasedTemplatePreflightTerminates(t *testing.T) {
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 32, MaxElements: 2048}
	value := sharedEmptyDAG(40)
	if err := preflightTemplateValue(value, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("aliased DAG accepted by preflight: %v", err)
	}
	budget := templateBudget{limits: limits, active: make(map[uintptr]bool)}
	if err := budget.walk(reflect.ValueOf(value), 0); !errors.Is(err, ErrDER) ||
		budget.visits > limits.MaxBytes+limits.MaxElements {
		t.Fatalf("aliased DAG exceeded visit budget: visits=%d error=%v", budget.visits, err)
	}
	name := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{
		Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: value,
	}}}
	if _, err := marshalName(nil, name, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("aliased name accepted: %v", err)
	}
	if !mldsa.Supported {
		return
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	request := &x509.CertificateRequest{Attributes: []pkix.AttributeTypeAndValueSET{{
		Type: asn1.ObjectIdentifier{1, 2, 3, 4},
		Value: [][]pkix.AttributeTypeAndValue{{{
			Type: asn1.ObjectIdentifier{1, 2, 3, 5}, Value: value,
		}}},
	}}}
	if _, err := CreateCertificateRequest(request, key, limits); !errors.Is(err, ErrDER) {
		t.Fatalf("aliased CSR attribute accepted: %v", err)
	}
}

func TestPreflightCountsOIDAsOneDERElement(t *testing.T) {
	oid := make(asn1.ObjectIdentifier, 100)
	oid[0], oid[1] = 1, 2
	for i := 2; i < len(oid); i++ {
		oid[i] = 1
	}
	limits := DERLimits{MaxBytes: 1000, MaxDepth: 8, MaxElements: 10}
	if err := preflightTemplateValue(oid, limits); err != nil {
		t.Fatalf("OID arcs counted as DER elements: %v", err)
	}
	der, err := asn1.Marshal(oid)
	if err != nil || validateDER(der, limits) != nil {
		t.Fatalf("OID not representable within DER limits: %v", err)
	}
}

func TestInvalidTemplateOIDAndDuplicatePolicyRefused(t *testing.T) {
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
	base := policyTestCertificate(now)
	cases := map[string]func(*x509.Certificate){
		"legacy negative arc": func(c *x509.Certificate) {
			c.PolicyIdentifiers = []asn1.ObjectIdentifier{{2, 5, 29, 32, 0, -1}}
		},
		"duplicate modern policy": func(c *x509.Certificate) {
			oid := mustParseOID(t, "1.2.3.4")
			c.Policies = []x509.OID{oid, oid}
		},
		"duplicate legacy policy": func(c *x509.Certificate) {
			c.PolicyIdentifiers = []asn1.ObjectIdentifier{{1, 2, 3, 4}, {1, 2, 3, 4}}
		},
		"CA without basic constraints": func(c *x509.Certificate) {
			c.BasicConstraintsValid = false
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			change(&candidate)
			if _, err := CreateCertificate(&candidate, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("invalid certificate template accepted: %v", err)
			}
		})
	}
	csrCases := []pkix.AttributeTypeAndValueSET{
		{Type: asn1.ObjectIdentifier{1, 2, -1, 4}, Value: [][]pkix.AttributeTypeAndValue{{{
			Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: "x",
		}}}},
		{Type: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: [][]pkix.AttributeTypeAndValue{{{
			Type: asn1.ObjectIdentifier{1, 2, -1, 4}, Value: "x",
		}}}},
	}
	for _, attribute := range csrCases {
		request := &x509.CertificateRequest{Attributes: []pkix.AttributeTypeAndValueSET{attribute}}
		if _, err := CreateCertificateRequest(request, key, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("negative CSR OID accepted: %v", err)
		}
	}
}

func TestRawCertificateSerialAndCRLFieldRefusals(t *testing.T) {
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
	signed, err := parseSignedDER(certDER, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := splitSequence(signed.tbs)
	if err != nil {
		t.Fatal(err)
	}
	for _, serial := range [][]byte{{0x02, 0x01, 0}, append([]byte{0x02, 0x15}, []byte("y"+strings.Repeat("x", 20))...)} {
		parts := make([][]byte, len(fields))
		for i, field := range fields {
			parts[i] = field.full
		}
		parts[1] = serial
		tbs, err := boundedSequence(testDERLimits, parts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := MarshalCertificate(tbs, key, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("invalid raw certificate serial accepted: %v", err)
		}
		malformed, err := signTBS(tbs, key, testDERLimits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCertificate(malformed, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("invalid raw certificate serial parsed: %v", err)
		}
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	validList, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(2), RevocationTime: now,
		}},
	}, issuer, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	signedList, err := parseSignedDER(validList, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	listFields, err := splitSequence(signedList.tbs)
	if err != nil || len(listFields) < 6 {
		t.Fatalf("CRL fields: %v", err)
	}
	entryFields, err := splitSequence(listFields[5].full)
	if err != nil || len(entryFields) != 1 {
		t.Fatalf("CRL entry list: %v", err)
	}
	entry, err := splitSequence(entryFields[0].full)
	if err != nil || len(entry) < 2 {
		t.Fatalf("CRL entry: %v", err)
	}
	for _, serial := range [][]byte{
		{0x02, 0x01, 0},
		append([]byte{0x02, 0x15}, []byte("y"+strings.Repeat("x", 20))...),
	} {
		badEntry, err := boundedSequence(testDERLimits, serial, entry[1].full)
		if err != nil {
			t.Fatal(err)
		}
		badEntries, err := boundedSequence(testDERLimits, badEntry)
		if err != nil {
			t.Fatal(err)
		}
		badParts := make([][]byte, len(listFields))
		for i, field := range listFields {
			badParts[i] = field.full
		}
		badParts[5] = badEntries
		badTBS, err := boundedSequence(testDERLimits, badParts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := MarshalRevocationList(badTBS, key, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("invalid raw CRL serial accepted: %v", err)
		}
		malformedList, err := signTBS(badTBS, key, testDERLimits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRevocationList(malformedList, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("invalid raw CRL serial parsed: %v", err)
		}
	}
	for _, number := range []*big.Int{new(big.Int).Lsh(big.NewInt(1), 159)} {
		list := &x509.RevocationList{
			Number: number, ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		}
		if _, err := CreateRevocationList(list, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("oversize CRL number accepted: %v", err)
		}
	}
	for _, reason := range []int{-1, 7, 11} {
		list := &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{{
				SerialNumber: big.NewInt(2), RevocationTime: now, ReasonCode: reason,
			}},
		}
		if _, err := CreateRevocationList(list, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
			t.Fatalf("invalid CRL reason accepted: %v", err)
		}
	}
	list := &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		RevokedCertificates: []pkix.RevokedCertificate{{SerialNumber: big.NewInt(2)}},
	}
	if _, err := CreateRevocationList(list, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("missing deprecated CRL entry date accepted: %v", err)
	}
}
