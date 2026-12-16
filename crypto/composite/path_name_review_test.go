package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func pathTestOrganizationName(t *testing.T, tag byte, value string) []byte {
	return pathTestAttributeName(t, asn1.ObjectIdentifier{2, 5, 4, 10}, tag, value)
}

func pathTestAttributeName(t *testing.T, identifier asn1.ObjectIdentifier, tag byte, value string) []byte {
	t.Helper()
	oid, err := asn1.Marshal(identifier)
	if err != nil {
		t.Fatal(err)
	}
	attribute := wrapDER(0x30, append(oid, wrapDER(tag, []byte(value))...))
	return wrapDER(0x30, wrapDER(0x31, attribute))
}

func TestExcludedDirectoryNameRejectsUncomparableAttributes(t *testing.T) {
	base := pathTestOrganizationName(t, 0x0c, "Blocked")
	issuer := pathCertificate{constraints: []pathNameConstraint{{
		pathName: pathName{tag: 0xa4, value: base},
	}}}
	for _, sample := range []struct {
		name  string
		tag   byte
		value string
	}{
		{"TeletexString", 0x14, "Blocked"},
		{"BMPString", 0x1e, "Blocked"},
		{"UniversalString", 0x1c, "Blocked"},
		{"IA5String", 0x16, "Blocked"},
		{"GeneralString", 0x1b, "Blocked"},
		{"NumericString", 0x12, "Blocked"},
		{"GraphicString", 0x19, "Blocked"},
		{"VideotexString", 0x15, "Blocked"},
		{"Unicode 3.2 unassigned", 0x0c, "₹"},
		{"private use", 0x0c, "\ue000"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			child := pathCertificate{names: []pathName{{
				tag: 0xa4, value: pathTestOrganizationName(t, sample.tag, sample.value),
			}}}
			work := 100
			if issuer.permitsNames(child, &work) {
				t.Fatal("excluded directoryName with uncomparable attribute was accepted")
			}
		})
	}
	issuer.constraints[0].value = pathTestOrganizationName(t, 0x0c, "₹")
	child := pathCertificate{names: []pathName{{tag: 0xa4, value: issuer.constraints[0].value}}}
	work := 100
	if issuer.permitsNames(child, &work) {
		t.Fatal("excluded directoryName with unpreparable base was accepted")
	}
	for _, sample := range []struct {
		name  string
		oid   asn1.ObjectIdentifier
		value string
	}{
		{"domainComponent", pathDomainComponentOID, "corp"},
		{"emailAddress", asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, "user@example.com"},
	} {
		t.Run(sample.name+" wrong encoding", func(t *testing.T) {
			base := pathTestAttributeName(t, sample.oid, 0x16, sample.value)
			child := pathCertificate{names: []pathName{{
				tag:   0xa4,
				value: pathTestAttributeName(t, sample.oid, 0x0c, sample.value),
			}}}
			issuer := pathCertificate{constraints: []pathNameConstraint{{
				pathName: pathName{tag: 0xa4, value: base},
			}}}
			budget := 100
			if issuer.permitsNames(child, &budget) {
				t.Fatal("IA5 attribute with non-IA5 encoding bypassed excluded directoryName")
			}
		})
	}
}

func TestExcludedDirectoryNameKeepsComparableOutsideName(t *testing.T) {
	issuer := pathCertificate{constraints: []pathNameConstraint{{
		pathName: pathName{tag: 0xa4, value: pathTestOrganizationName(t, 0x0c, "Blocked")},
	}}}
	child := pathCertificate{names: []pathName{{
		tag: 0xa4, value: pathTestOrganizationName(t, 0x13, "Allowed"),
	}}}
	work := 100
	if !issuer.permitsNames(child, &work) {
		t.Fatal("comparable name outside excluded subtree was refused")
	}
	child.names[0].value = pathTestOrganizationName(t, 0x13, "Blocked")
	if issuer.permitsNames(child, &work) {
		t.Fatal("comparable name inside excluded subtree was accepted")
	}
}

func TestPathNameDNSAndHostlessURI(t *testing.T) {
	if !validPathName(0x82, []byte("Example.COM"), false) {
		t.Fatal("mixed-case DNS name was refused")
	}
	if !validPathName(0x86, []byte("urn:uuid:12345678-1234-1234-1234-123456789abc"), false) {
		t.Fatal("URI without an authority was refused")
	}
	if !validPathName(0x86, []byte("ldap:///cn=CA,dc=example,dc=com?authorityRevocationList;binary"), false) {
		t.Fatal("LDAP distribution point without a host was refused")
	}
	if !validPathName(0x82, []byte("*.Example.COM"), false) {
		t.Fatal("leftmost DNS wildcard was refused")
	}
	for _, invalid := range []string{"*.*.example.com", "a*.example.com"} {
		if validPathName(0x82, []byte(invalid), false) {
			t.Fatalf("invalid wildcard accepted: %q", invalid)
		}
	}
	for _, invalid := range []string{"bad_host.example", "ab--cd.example", "example.com."} {
		if validPathName(0x82, []byte(invalid), false) {
			t.Fatalf("invalid IDNA2008 domain accepted: %q", invalid)
		}
	}
	issuer := pathCertificate{constraints: []pathNameConstraint{{
		pathName:  pathName{tag: 0x86, value: []byte("example.com")},
		permitted: true,
	}}}
	child := pathCertificate{names: []pathName{{
		tag: 0x86, value: []byte("urn:uuid:12345678-1234-1234-1234-123456789abc"),
	}}}
	work := 100
	if issuer.permitsNames(child, &work) {
		t.Fatal("hostless URI bypassed a URI name constraint")
	}
}

func TestURIHostValidationAtNameBoundary(t *testing.T) {
	for _, valid := range []string{
		"https://Example.COM/path",
		"https://127.0.0.1/path",
		"urn:uuid:12345678-1234-1234-1234-123456789abc",
		"ldap:///cn=CA,dc=example,dc=com?authorityRevocationList;binary",
	} {
		if !validPathName(0x86, []byte(valid), false) {
			t.Errorf("valid URI name refused: %q", valid)
		}
	}
	for _, invalid := range []string{
		"https://example%EF%BC%8Ecom/path",
		"https://bücher.example/path",
		"https://bad_host.example/path",
		"https://:443/path",
		"https://example.com./path",
	} {
		if validPathName(0x86, []byte(invalid), false) {
			t.Errorf("invalid URI host accepted: %q", invalid)
		}
		if _, err := readPathNames(wrapDER(0x30, wrapDER(0x86, []byte(invalid))), testDERLimits); err == nil {
			t.Errorf("invalid URI SAN accepted at parser boundary: %q", invalid)
		}
	}
}

func TestDNSWildcardNameConstraints(t *testing.T) {
	child := pathCertificate{names: []pathName{{tag: 0x82, value: []byte("*.Example.COM")}}}
	for _, sample := range []struct {
		name      string
		base      string
		permitted bool
		want      bool
	}{
		{"permitted parent", "example.com", true, true},
		{"permitted exact child", "www.example.com", true, false},
		{"excluded parent", "example.com", false, false},
		{"excluded possible child", "www.example.com", false, false},
		{"excluded deeper child", "a.www.example.com", false, true},
		{"excluded unrelated", "other.com", false, true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			issuer := pathCertificate{constraints: []pathNameConstraint{{
				pathName:  pathName{tag: 0x82, value: []byte(sample.base)},
				permitted: sample.permitted,
			}}}
			work := 100
			if got := issuer.permitsNames(child, &work); got != sample.want {
				t.Fatalf("constraint %q: got %t, want %t", sample.base, got, sample.want)
			}
		})
	}
}

func TestDirectoryEmailAddressCaseInsensitive(t *testing.T) {
	mailbox := func(value string) pathAttribute {
		return pathAttribute{
			oid: pathEmailAddressOID,
			value: derElement{
				tag:   0x16,
				value: []byte(value),
			},
		}
	}
	if !pathAttributeMatches(mailbox("User@Example.COM"), mailbox("user@example.com")) {
		t.Fatal("emailAddress attribute comparison ignored RFC 5280 case folding")
	}
}

func TestSubjectEmailAddressValidationWithoutConstraints(t *testing.T) {
	mailboxOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	valid := pathTestAttributeName(t, mailboxOID, 0x16, "user@example.com")
	_, emails, err := readPathSubjectNames(valid, testDERLimits)
	if err != nil || len(emails) != 1 || string(emails[0].value) != "user@example.com" {
		t.Fatalf("valid subject email refused: %v, %+v", err, emails)
	}
	for _, sample := range []struct {
		name  string
		tag   byte
		value string
	}{
		{"UTF8String", 0x0c, "user@example.com"},
		{"invalid mailbox", 0x16, "user@@example.com"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			subject := pathTestAttributeName(t, mailboxOID, sample.tag, sample.value)
			if _, _, err := readPathSubjectNames(subject, testDERLimits); !errors.Is(err, ErrChain) {
				t.Fatalf("invalid subject email accepted without constraints: %v", err)
			}
		})
	}
}

func TestEmptyDistinguishedNamesDoNotChain(t *testing.T) {
	empty := wrapDER(0x30, nil)
	if pathDNEqual(empty, empty) {
		t.Fatal("two empty distinguished names were treated as an issuer link")
	}
}

func TestVerifyChainWildcardAndHostlessURI(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	wildcard := newTestPathWithDNS(t, MLDSA44Ed25519,
		[]string{"example.com"}, []string{"*.Example.COM"})
	if _, err := VerifyChain(wildcard.anchor, wildcard.path, wildcard.crls, wildcard.options); err != nil {
		t.Fatalf("constrained wildcard chain refused: %v", err)
	}
	hostless := newTestPath(t, MLDSA44Ed25519)
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("urn:uuid:12345678-1234-1234-1234-123456789abc")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "service"},
		NotBefore:    hostless.options.Time.Add(-time.Hour),
		NotAfter:     hostless.options.Time.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		URIs:         []*url.URL{uri},
	}, hostless.intermediate, mustPublic(t, key), hostless.intermediateKey, hostless.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	hostless.path[1] = leaf
	if _, err := VerifyChain(hostless.anchor, hostless.path, hostless.crls, hostless.options); err != nil {
		t.Fatalf("hostless URI chain refused: %v", err)
	}
}

func TestVerifyChainExcludedDirectoryNameEncoding(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	base := pathTestOrganizationName(t, 0x0c, "Blocked")
	excluded := wrapDER(0x30, wrapDER(0xa1,
		wrapDER(0x30, wrapDER(0xa4, base))))
	intermediateDER, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "path intermediate"},
		NotBefore:             fixture.options.Time.Add(-time.Hour),
		NotAfter:              fixture.options.Time.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 30},
			Critical: true,
			Value:    excluded,
		}},
	}, fixture.root, mustPublic(t, fixture.intermediateKey), fixture.rootKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := ParseCertificate(intermediateDER, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.path[0] = intermediateDER
	issue := func(tag byte, organization string) []byte {
		t.Helper()
		leafKey, err := Generate(MLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		leafDER, err := CreateCertificateFromIssuer(&x509.Certificate{
			SerialNumber: big.NewInt(3),
			RawSubject:   pathTestOrganizationName(t, tag, organization),
			NotBefore:    fixture.options.Time.Add(-time.Hour),
			NotAfter:     fixture.options.Time.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, intermediate, mustPublic(t, leafKey), fixture.intermediateKey, fixture.options.DERLimits)
		if err != nil {
			t.Fatal(err)
		}
		return leafDER
	}
	fixture.path[1] = issue(0x0c, "Allowed")
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("comparable subject outside excluded subtree was refused: %v", err)
	}
	for _, sample := range []struct {
		name string
		tag  byte
	}{
		{"TeletexString", 0x14},
		{"GeneralString", 0x1b},
		{"NumericString", 0x12},
	} {
		t.Run(sample.name, func(t *testing.T) {
			fixture.path[1] = issue(sample.tag, "Blocked")
			if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) ||
				!strings.Contains(err.Error(), "name constraint") {
				t.Fatalf("excluded directoryName with %s was not refused by the name constraint: %v", sample.name, err)
			}
		})
	}
}

func TestVerifyChainNameWorkBound(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPathWithDNS(t, MLDSA44Ed25519,
		[]string{"example.test"}, []string{"one.example.test", "two.example.test"})
	fixture.options.MaxNameWork = 2
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); err != nil {
		t.Fatalf("path within name work budget refused: %v", err)
	}
	fixture.options.MaxNameWork = 1
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("name work budget exhaustion accepted: %v", err)
	}
}

func TestVerifyChainRejectsNonCAKeyCertSign(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	fixture := newTestPath(t, MLDSA44Ed25519)
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "service"},
		NotBefore:    fixture.options.Time.Add(-time.Hour),
		NotAfter:     fixture.options.Time.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, fixture.intermediate, mustPublic(t, key), fixture.intermediateKey, fixture.options.DERLimits)
	if err != nil {
		t.Fatal(err)
	}
	fixture.path[1] = leaf
	if _, err := VerifyChain(fixture.anchor, fixture.path, fixture.crls, fixture.options); !errors.Is(err, ErrChain) {
		t.Fatalf("non-CA certificate with keyCertSign accepted: %v", err)
	}
}
