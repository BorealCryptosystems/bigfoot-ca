package composite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestDirectCertificateTemplateFields(t *testing.T) {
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
	uri, err := url.Parse("https://example.invalid/service")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:                big.NewInt(42),
		Subject:                     pkix.Name{CommonName: "composite root"},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		SubjectKeyId:                []byte{1, 2, 3, 4},
		OCSPServer:                  []string{"https://ocsp.example.invalid"},
		IssuingCertificateURL:       []string{"https://example.invalid/root.der"},
		DNSNames:                    []string{"example.invalid"},
		EmailAddresses:              []string{"ca@example.invalid"},
		IPAddresses:                 []net.IP{net.ParseIP("192.0.2.1")},
		URIs:                        []*url.URL{uri},
		PolicyIdentifiers:           []asn1.ObjectIdentifier{{1, 2, 3, 4}},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"example.invalid"},
		ExcludedDNSDomains:          []string{"blocked.example.invalid"},
		CRLDistributionPoints:       []string{"https://example.invalid/root.crl"},
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{1, 2, 3, 9}, Value: []byte{0x05, 0x00},
		}},
	}
	der, err := CreateCertificate(template, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := ParseCertificate(der, testDERLimits)
	if err != nil || cert.VerifySignature(public) != nil {
		t.Fatalf("parse or verify certificate: %v", err)
	}
	metadata, err := cert.Metadata()
	if err != nil {
		t.Fatalf("Go metadata: %v", err)
	}
	if metadata.KeyUsage != template.KeyUsage || !metadata.IsCA ||
		len(metadata.ExtKeyUsage) != 1 || len(metadata.DNSNames) != 1 ||
		len(metadata.PolicyIdentifiers) != 1 ||
		len(metadata.PermittedDNSDomains) != 1 ||
		len(metadata.CRLDistributionPoints) != 1 ||
		len(metadata.OCSPServer) != 1 || len(metadata.IssuingCertificateURL) != 1 {
		t.Fatalf("template field lost: %+v", metadata)
	}
	if len(cert.Extensions()) != 10 {
		t.Fatalf("got %d extensions, want 10", len(cert.Extensions()))
	}
	_, classicalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	classicalDER, err := x509.CreateCertificate(rand.Reader, template, template, classicalKey.Public(), classicalKey)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := x509.ParseCertificate(classicalDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, extension := range classical.Extensions {
		// Go's policy field selection depends on GODEBUG; both encodings are
		// checked through the parsed field assertion above.
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 32}) {
			continue
		}
		found := false
		for _, candidate := range metadata.Extensions {
			if extension.Id.Equal(candidate.Id) {
				found = true
				if extension.Critical != candidate.Critical || !bytes.Equal(extension.Value, candidate.Value) {
					t.Fatalf("extension %v differs from Go X.509", extension.Id)
				}
			}
		}
		if !found {
			t.Fatalf("extension %v missing", extension.Id)
		}
	}
}

func TestDirectCSRTemplateAttributes(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "subject.example.invalid"},
		DNSNames: []string{"subject.example.invalid"},
		Attributes: []pkix.AttributeTypeAndValueSET{{
			Type: asn1.ObjectIdentifier{1, 2, 3, 4},
			Value: [][]pkix.AttributeTypeAndValue{{{
				Type: asn1.ObjectIdentifier{1, 2, 3, 5}, Value: []byte{1, 2, 3},
			}}},
		}},
	}
	der, err := CreateCertificateRequest(template, key, testDERLimits)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	request, err := ParseCertificateRequest(der, testDERLimits)
	if err != nil || request.VerifySignature(request.SubjectPublicKey()) != nil {
		t.Fatalf("parse or verify CSR: %v", err)
	}
	if len(request.Attributes()) != 2 || len(request.Extensions()) != 1 {
		t.Fatal("opaque attribute or requested SAN missing")
	}
	if _, err := request.Metadata(); err == nil {
		t.Fatal("Go view silently omitted opaque attribute")
	}
}

func TestOutputLimitsDistinguishThreeSignedFormats(t *testing.T) {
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
	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	certDER, err := CreateCertificate(certTemplate, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	csrTemplate := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}
	csrDER, err := CreateCertificateRequest(csrTemplate, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	crlTemplate := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
	crlDER, err := CreateRevocationList(crlTemplate, cert, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		name string
		der  []byte
		make func(DERLimits) ([]byte, error)
	}{
		{"CSR", csrDER, func(l DERLimits) ([]byte, error) { return CreateCertificateRequest(csrTemplate, key, l) }},
		{"certificate", certDER, func(l DERLimits) ([]byte, error) { return CreateCertificate(certTemplate, nil, public, key, l) }},
		{"CRL", crlDER, func(l DERLimits) ([]byte, error) { return CreateRevocationList(crlTemplate, cert, key, l) }},
	} {
		t.Run(pair.name, func(t *testing.T) {
			limit := testDERLimits
			limit.MaxBytes = len(pair.der)
			if _, err := pair.make(limit); err != nil {
				t.Fatalf("exact output bound rejected: %v", err)
			}
			limit.MaxBytes = len(pair.der) - 1
			if _, err := pair.make(limit); err == nil {
				t.Fatal("oversize output accepted")
			}
		})
	}
	if bytes.Equal(certDER, crlDER) {
		t.Fatal("test fixture reused same format")
	}
}
