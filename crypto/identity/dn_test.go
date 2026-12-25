// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func dnAttr(oid asn1.ObjectIdentifier, tag int, value string) pkix.AttributeTypeAndValue {
	return pkix.AttributeTypeAndValue{
		Type:  oid,
		Value: asn1.RawValue{Tag: tag, Bytes: []byte(value)},
	}
}

func dnTestDER(t testing.TB, rdns ...pkix.RelativeDistinguishedNameSET) []byte {
	t.Helper()
	result, err := asn1.Marshal(pkix.RDNSequence(rdns))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func dnMustParse(t testing.TB, der []byte) DistinguishedName {
	t.Helper()
	result, err := ParseDN(der)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestDNRecertification(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, tag int, name string) *x509.Certificate {
		t.Helper()
		subject := dnTestDER(t, pkix.RelativeDistinguishedNameSET{
			dnAttr(asn1.ObjectIdentifier{2, 5, 4, 3}, tag, name),
		})
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			NotBefore:             time.Unix(1700000000, 0),
			NotAfter:              time.Unix(1800000000, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			RawSubject:            subject,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.CheckSignatureFrom(cert); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	first := issue(1, asn1.TagPrintableString, " Example  CA ")
	next := issue(2, asn1.TagUTF8String, "example ca")
	other := issue(3, asn1.TagUTF8String, "example CB")
	a := dnMustParse(t, first.RawSubject)
	b := dnMustParse(t, next.RawSubject)
	c := dnMustParse(t, other.RawSubject)
	if !bytes.Equal(first.RawSubjectPublicKeyInfo, next.RawSubjectPublicKeyInfo) ||
		!bytes.Equal(first.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
		t.Fatal("issuer key changed")
	}
	if !a.Equal(b) || !b.Equal(a) || a.Digest() != b.Digest() || a.Equal(c) || c.Equal(a) {
		t.Fatal("incorrect issuer name equivalence")
	}
	if !bytes.Equal(a.RawDER(), first.RawSubject) || !bytes.Equal(b.RawDER(), next.RawSubject) ||
		bytes.Equal(a.RawDER(), b.RawDER()) {
		t.Fatal("lost exact issuer name encodings")
	}
}

func TestDNMultivaluedRDN(t *testing.T) {
	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	org := asn1.ObjectIdentifier{2, 5, 4, 10}
	dc := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	mail := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	first := pkix.RelativeDistinguishedNameSET{
		dnAttr(cn, asn1.TagUTF8String, "Straße"),
		dnAttr(org, asn1.TagUTF8String, "Café"),
	}
	// Leading spaces change DER member order, even though the prepared
	// values are equal. The second value uses a decomposed accent.
	alias := pkix.RelativeDistinguishedNameSET{
		dnAttr(cn, asn1.TagPrintableString, "STRASSE"),
		dnAttr(org, asn1.TagUTF8String, "   CAFE"+string('\u0301')),
	}
	last := pkix.RelativeDistinguishedNameSET{
		dnAttr(dc, asn1.TagIA5String, "EXAMPLE"),
		dnAttr(mail, asn1.TagIA5String, "CA@EXAMPLE.ORG"),
	}
	lower := pkix.RelativeDistinguishedNameSET{
		dnAttr(dc, asn1.TagIA5String, "example"),
		dnAttr(mail, asn1.TagIA5String, "ca@example.org"),
	}
	a := dnMustParse(t, dnTestDER(t, first, last))
	b := dnMustParse(t, dnTestDER(t, alias, lower))
	if !a.Equal(b) || !bytes.Equal(a.Canonical(), b.Canonical()) {
		t.Fatal("equivalent multi-valued RDN did not match")
	}
	for _, distinct := range [][]byte{
		dnTestDER(t, last, first),
		dnTestDER(t, first[:1], first[1:], last),
		dnTestDER(t, first[:1], last),
		dnTestDER(t, first, last, last),
		dnTestDER(t, pkix.RelativeDistinguishedNameSET{
			dnAttr(cn, asn1.TagUTF8String, "Café"),
			dnAttr(org, asn1.TagUTF8String, "Straße"),
		}, last),
	} {
		if a.Equal(dnMustParse(t, distinct)) {
			t.Fatal("lost RDN order, boundaries, cardinality or attribute type")
		}
	}
}

func TestDNCanonicalVectorAndOwnership(t *testing.T) {
	// CN=A. Fix the comparison format independently of the tuple writer.
	input, err := hex.DecodeString("300c310a30080603550403130141")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString(
		"0000000d626967666f6f742f646e2f7631" +
			"000000380000000e626967666f6f742f72646e2f7631" +
			"000000220000000e626967666f6f742f6176612f7631" +
			"00000005060355040300000003206120")
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(input)
	name := dnMustParse(t, input)
	input[0] ^= 1
	name.RawDER()[0] ^= 1
	name.Canonical()[0] ^= 1
	if !bytes.Equal(name.RawDER(), original) || !bytes.Equal(name.Canonical(), expected) ||
		name.Digest() != sha256.Sum256(expected) {
		t.Fatalf("incorrect original or comparison tuple %x", name.Canonical())
	}
	var zero DistinguishedName
	if zero.Equal(zero) || zero.Equal(name) || name.Equal(zero) || zero.Digest() != [sha256.Size]byte{} {
		t.Fatal("zero value compared as a valid name")
	}
}

func TestDNAttributeProfile(t *testing.T) {
	// Printable-only names also use case-ignore preparation. Different
	// values of the same type in one RDN must survive without flattening.
	country := asn1.ObjectIdentifier{2, 5, 4, 6}
	serial := asn1.ObjectIdentifier{2, 5, 4, 5}
	ou := asn1.ObjectIdentifier{2, 5, 4, 11}
	name := func(c, s string, units ...string) DistinguishedName {
		rdn := pkix.RelativeDistinguishedNameSET{
			dnAttr(country, asn1.TagPrintableString, c),
			dnAttr(serial, asn1.TagPrintableString, s),
		}
		for _, unit := range units {
			rdn = append(rdn, dnAttr(ou, asn1.TagUTF8String, unit))
		}
		return dnMustParse(t, dnTestDER(t, rdn))
	}
	a := name("CA", "IM  1", "alpha", "omega")
	b := name("ca", "im 1", "omega", "ALPHA")
	if !a.Equal(b) || a.Equal(name("CA", "IM 1", "alpha+OU=omega")) ||
		a.Equal(name("CA", "IM 1", "alpha", "beta")) {
		t.Fatal("attribute values, matching rules or delimiters confused")
	}
}

func TestDNRejectsMalformedOrAmbiguous(t *testing.T) {
	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	dc := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	mail := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	valid := dnAttr(cn, asn1.TagUTF8String, "name")
	rejects := func(name string, der []byte) {
		t.Helper()
		got, err := ParseDN(der)
		if !errors.Is(err, ErrInvalidDN) || len(got.RawDER()) != 0 || len(got.Canonical()) != 0 {
			t.Errorf("accepted %s or returned partial data", name)
		}
	}
	for name, attr := range map[string]pkix.AttributeTypeAndValue{
		"unknown rule":       dnAttr(asn1.ObjectIdentifier{1, 2, 3, 4}, asn1.TagUTF8String, "name"),
		"empty":              dnAttr(cn, asn1.TagUTF8String, ""),
		"insignificant":      dnAttr(cn, asn1.TagUTF8String, " \u00ad\t"),
		"unassigned":         dnAttr(cn, asn1.TagUTF8String, "\U0001f600"),
		"private use":        dnAttr(cn, asn1.TagUTF8String, "\ue000"),
		"stream-safe limit":  dnAttr(cn, asn1.TagUTF8String, "a"+strings.Repeat("\u0300", 32)),
		"nul":                dnAttr(cn, asn1.TagUTF8String, "a\x00b"),
		"utf8":               dnAttr(cn, asn1.TagUTF8String, "\xff"),
		"printable":          dnAttr(cn, asn1.TagPrintableString, "a@b"),
		"unsupported string": dnAttr(cn, asn1.TagBMPString, "\x00A"),
		"wrong tag":          dnAttr(cn, asn1.TagIA5String, "CA"),
		"domain tag":         dnAttr(dc, asn1.TagUTF8String, "example"),
		"domain separator":   dnAttr(dc, asn1.TagIA5String, "example.org"),
		"domain label":       dnAttr(dc, asn1.TagIA5String, "xn--"),
		"mail":               dnAttr(mail, asn1.TagIA5String, "a@@b"),
		"nonascii mail":      dnAttr(mail, asn1.TagIA5String, "é@b.org"),
		"country":            dnAttr(asn1.ObjectIdentifier{2, 5, 4, 6}, asn1.TagPrintableString, "A1"),
		"invalid serial tag": dnAttr(asn1.ObjectIdentifier{2, 5, 4, 5}, asn1.TagUTF8String, "01"),
		"too long":           dnAttr(cn, asn1.TagUTF8String, strings.Repeat("a", 4097)),
	} {
		rejects(name, dnTestDER(t, pkix.RelativeDistinguishedNameSET{attr}))
	}
	rejects("duplicate", dnTestDER(t, pkix.RelativeDistinguishedNameSET{valid, valid}))
	rejects("duplicate after normalization", dnTestDER(t, pkix.RelativeDistinguishedNameSET{
		valid, dnAttr(cn, asn1.TagPrintableString, " NAME ")}))
	for _, malformed := range []string{
		"", "3000", "30023100", "30023000", "300431023000", "300c310a3008060355040313014100",
		"300d310b3009060455800403130141", "300e310c300a06035504031301410500",
		"301631143008060355040313014230080603550403130141",
		"30810c310a30080603550403130141", "308400010000", "3084ffffffff",
	} {
		encoded, err := hex.DecodeString(malformed)
		if err != nil {
			t.Fatal(err)
		}
		rejects(malformed, encoded)
	}
	good := dnTestDER(t, pkix.RelativeDistinguishedNameSET{valid})
	for i := 0; i < len(good); i++ {
		rejects("truncated", good[:i])
	}
}

func TestDNLimits(t *testing.T) {
	attr := dnAttr(asn1.ObjectIdentifier{2, 5, 4, 10}, asn1.TagUTF8String, "o")
	rdns := make(pkix.RDNSequence, dnMaxAttributes+1)
	for i := range rdns {
		rdns[i] = pkix.RelativeDistinguishedNameSET{attr}
	}
	dnMustParse(t, dnTestDER(t, rdns[:dnMaxAttributes]...))
	if _, err := ParseDN(dnTestDER(t, rdns...)); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("attribute budget not enforced")
	}
	large := dnAttr(attr.Type, asn1.TagUTF8String, strings.Repeat("A", 4096))
	dnMustParse(t, dnTestDER(t, pkix.RelativeDistinguishedNameSET{large}))
	for i := range rdns[:16] {
		rdns[i] = pkix.RelativeDistinguishedNameSET{large}
	}
	if _, err := ParseDN(dnTestDER(t, rdns[:16]...)); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("byte budget not enforced")
	}
	if _, ok := composite.PrepareDirectoryValue(attr.Type, asn1.TagUTF8String|0x80, []byte("O")); ok {
		t.Fatal("non-universal tag accepted")
	}
}
