package composite

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestTemplateRefusalsBeforeCompositeSigning(t *testing.T) {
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
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	certDER, err := CreateCertificate(certificate, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	crl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}
	request.SignatureAlgorithm = x509.PureEd25519
	if _, err := CreateCertificateRequest(request, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("classical CSR algorithm: %v", err)
	}
	certificate.SignatureAlgorithm = x509.PureEd25519
	if _, err := CreateCertificate(certificate, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("classical certificate algorithm: %v", err)
	}
	crl.SignatureAlgorithm = x509.PureEd25519
	if _, err := CreateRevocationList(crl, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("classical CRL algorithm: %v", err)
	}
	certificate.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	certificate.KeyUsage = x509.KeyUsage(1 << 16)
	if _, err := CreateCertificate(certificate, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("truncated key usage: %v", err)
	}
	request.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	request.Subject.CommonName = strings.Repeat("x", 1<<20)
	limit := testDERLimits
	limit.MaxBytes = 16 << 10
	if _, err := CreateCertificateRequest(request, key, limit); !errors.Is(err, ErrDER) {
		t.Fatalf("unbounded subject: %v", err)
	}
	crl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	crl.ExtraExtensions = []pkix.Extension{{
		Id: asn1.ObjectIdentifier{2, 5, 29, 20}, Value: []byte{0x02, 0x01, 0x02},
	}}
	if _, err := CreateRevocationList(crl, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("duplicate CRL number extension: %v", err)
	}
	crl.ExtraExtensions = nil
	crl.RevokedCertificates = []pkix.RevokedCertificate{{
		SerialNumber: big.NewInt(2), RevocationTime: now,
	}}
	crl.RevokedCertificateEntries = []x509.RevocationListEntry{{
		SerialNumber: big.NewInt(3), RevocationTime: now,
	}}
	if _, err := CreateRevocationList(crl, issuer, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("one revocation representation silently discarded: %v", err)
	}
	certificate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	certificate.Policies = []x509.OID{mustParseOID(t, "1.2.3.4")}
	certificate.PolicyIdentifiers = []asn1.ObjectIdentifier{{1, 2, 3, 5}}
	if _, err := CreateCertificate(certificate, nil, public, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("one policy representation silently discarded: %v", err)
	}
	request.Subject.CommonName = "leaf"
	request.DNSNames = []string{"leaf.example.invalid"}
	request.ExtraExtensions = []pkix.Extension{{
		Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: []byte{0x30, 0x00},
	}}
	if _, err := CreateCertificateRequest(request, key, testDERLimits); !errors.Is(err, ErrDER) {
		t.Fatalf("one SAN representation silently discarded: %v", err)
	}
}

func mustParseOID(t *testing.T, value string) x509.OID {
	t.Helper()
	oid, err := x509.ParseOID(value)
	if err != nil {
		t.Fatal(err)
	}
	return oid
}

func TestDirectCRLEntryReasonAndExtensions(t *testing.T) {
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
	certDER, err := CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, public, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	der, err := CreateRevocationList(&x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(7), RevocationTime: now, ReasonCode: 1,
		}},
	}, issuer, key, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseRevocationList(der, testDERLimits)
	if err != nil || list.VerifySignature(public) != nil {
		t.Fatalf("parse or verify CRL: %v", err)
	}
	if len(list.RevokedEntries()) != 1 || len(list.RevokedEntries()[0].Extensions) != 1 {
		t.Fatal("revocation reason extension lost")
	}
	metadata, err := list.Metadata()
	if err != nil || len(metadata.RevokedCertificateEntries) != 1 ||
		metadata.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Fatalf("reason code changed: %v", err)
	}
}
