package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func policyTestCertificate(now time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: "policy root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func TestPolicyControlsAndBothPolicyViews(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			testPolicyControlsAndBothViews(t, profile)
		})
	}
}

func testPolicyControlsAndBothViews(t *testing.T, profile Profile) {
	t.Helper()
	key, err := Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	template := policyTestCertificate(time.Now().UTC().Truncate(time.Second))
	template.Policies = []x509.OID{mustParseOID(t, "1.2.3.4")}
	template.PolicyIdentifiers = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
	template.PolicyMappings = []x509.PolicyMapping{{
		IssuerDomainPolicy:  mustParseOID(t, "1.2.3.4"),
		SubjectDomainPolicy: mustParseOID(t, "1.2.3.5"),
	}}
	template.RequireExplicitPolicyZero = true
	template.InhibitPolicyMapping = 2
	template.InhibitAnyPolicyZero = true
	der, err := CreateCertificate(template, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(der, testDERLimits)
	if err != nil || parsed.VerifySignature(public) != nil {
		t.Fatalf("parse or signature: %v", err)
	}
	metadata, err := parsed.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	if !metadata.RequireExplicitPolicyZero || metadata.InhibitPolicyMapping != 2 ||
		!metadata.InhibitAnyPolicyZero || len(metadata.PolicyMappings) != 1 ||
		len(metadata.Policies) != 1 || len(metadata.PolicyIdentifiers) != 1 {
		t.Fatalf("policy fields changed: %+v", metadata)
	}
	expected := []struct {
		oid asn1.ObjectIdentifier
		der []byte
	}{
		{asn1.ObjectIdentifier{2, 5, 29, 33}, []byte{0x30, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x06, 0x03, 0x2a, 0x03, 0x05}},
		{asn1.ObjectIdentifier{2, 5, 29, 36}, []byte{0x30, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x02}},
		{asn1.ObjectIdentifier{2, 5, 29, 54}, []byte{0x02, 0x01, 0x00}},
	}
	for _, want := range expected {
		found := false
		for _, extension := range metadata.Extensions {
			if extension.Id.Equal(want.oid) {
				found = true
				if !extension.Critical || !bytes.Equal(extension.Value, want.der) {
					t.Fatalf("policy extension %v differs from RFC 5280 syntax", want.oid)
				}
			}
		}
		if !found {
			t.Fatalf("missing %v", want.oid)
		}
	}
}

func TestPolicyControlsRejectInvalidInputs(t *testing.T) {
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
	base := policyTestCertificate(time.Now().UTC().Truncate(time.Second))
	cases := map[string]func(*x509.Certificate){
		"empty policy OID": func(c *x509.Certificate) {
			c.Policies = []x509.OID{{}}
		},
		"inconsistent views": func(c *x509.Certificate) {
			c.Policies = []x509.OID{mustParseOID(t, "1.2.3.4")}
			c.PolicyIdentifiers = []asn1.ObjectIdentifier{{1, 2, 3, 5}}
		},
		"anyPolicy mapping": func(c *x509.Certificate) {
			c.PolicyMappings = []x509.PolicyMapping{{
				IssuerDomainPolicy:  mustParseOID(t, "2.5.29.32.0"),
				SubjectDomainPolicy: mustParseOID(t, "1.2.3.4"),
			}}
		},
		"empty mapping OID": func(c *x509.Certificate) {
			c.PolicyMappings = []x509.PolicyMapping{{
				IssuerDomainPolicy:  x509.OID{},
				SubjectDomainPolicy: mustParseOID(t, "1.2.3.4"),
			}}
		},
		"empty EKU OID": func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{}}
		},
		"negative skip": func(c *x509.Certificate) {
			c.RequireExplicitPolicy = -2
		},
		"zero flag conflict": func(c *x509.Certificate) {
			c.InhibitAnyPolicy = 2
			c.InhibitAnyPolicyZero = true
		},
		"zero serial": func(c *x509.Certificate) {
			c.SerialNumber = big.NewInt(0)
		},
		"long serial": func(c *x509.Certificate) {
			c.SerialNumber = new(big.Int).Lsh(big.NewInt(1), 159)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := *base
			change(&candidate)
			if _, err := CreateCertificate(&candidate, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
				t.Fatalf("expected ErrDER, got %v", err)
			}
		})
	}
}

func TestNamePreflightIgnoresParsedNames(t *testing.T) {
	name := pkix.Name{CommonName: "root"}
	name.Names = []pkix.AttributeTypeAndValue{{
		Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: strings.Repeat("x", 1<<20),
	}}
	limits := DERLimits{MaxBytes: 1000, MaxDepth: 16, MaxElements: 100}
	got, err := marshalName(nil, name, limits)
	if err != nil || !bytes.Contains(got, []byte("root")) {
		t.Fatalf("ignored Name.Names affected DER: %v", err)
	}
	name.ExtraNames = []pkix.AttributeTypeAndValue{{
		Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "override",
	}}
	name.CommonName = strings.Repeat("x", 1<<20)
	got, err = marshalName(nil, name, limits)
	if err != nil || !bytes.Contains(got, []byte("override")) {
		t.Fatalf("overridden CommonName affected DER: %v", err)
	}
}

func TestCertificateConstraintFieldsAndRawSubject(t *testing.T) {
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
	_, network, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	rawSubject, err := asn1.Marshal(pkix.Name{CommonName: "raw root"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	template := policyTestCertificate(time.Now().UTC().Truncate(time.Second))
	template.Subject.CommonName = "ignored"
	template.RawSubject = rawSubject
	template.MaxPathLenZero = true
	template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
	template.Policies = []x509.OID{mustParseOID(t, "1.2.3.5")}
	template.PermittedIPRanges = []*net.IPNet{network}
	template.PermittedEmailAddresses = []string{"root@example.invalid"}
	template.PermittedURIDomains = []string{"example.invalid"}
	template.PermittedDNSDomainsCritical = true
	der, err := CreateCertificate(template, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(der, testDERLimits)
	if err != nil || parsed.VerifySignature(public) != nil {
		t.Fatalf("parse or signature: %v", err)
	}
	metadata, err := parsed.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Subject.CommonName != "raw root" || !metadata.MaxPathLenZero ||
		len(metadata.UnknownExtKeyUsage) != 1 || len(metadata.Policies) != 1 ||
		len(metadata.PermittedIPRanges) != 1 ||
		len(metadata.PermittedEmailAddresses) != 1 ||
		len(metadata.PermittedURIDomains) != 1 {
		t.Fatalf("constraint or subject lost: %+v", metadata)
	}
}
