//go:build go1.27

package mldsa_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type realMLDSAEncoding struct {
	oid           asn1.ObjectIdentifier
	publicSize    int
	signatureSize int
}

func realEncodingForProfile(t *testing.T, profile string) realMLDSAEncoding {
	t.Helper()
	// RFC 9881, Section 2 registers these OIDs; FIPS 204 fixes the independent sizes.
	base := []int{2, 16, 840, 1, 101, 3, 4, 3}
	switch profile {
	case "ML-DSA-44":
		return realMLDSAEncoding{append(base, 17), 1312, 2420}
	case "ML-DSA-65":
		return realMLDSAEncoding{append(base, 18), 1952, 3309}
	case "ML-DSA-87":
		return realMLDSAEncoding{append(base, 19), 2592, 4627}
	default:
		t.Fatalf("unsupported profile for DER inspection: %s", profile)
		return realMLDSAEncoding{}
	}
}

func realCheckAlgorithmIdentifier(t *testing.T, label string,
	algorithm pkix.AlgorithmIdentifier, expected realMLDSAEncoding) {
	t.Helper()
	if !algorithm.Algorithm.Equal(expected.oid) || len(algorithm.Parameters.FullBytes) != 0 {
		t.Fatalf("%s has an unexpected ML-DSA OID or non-absent parameters", label)
	}
}

func realCheckCertificateDER(t *testing.T, label string,
	cert *x509.Certificate, expected realMLDSAEncoding) {
	t.Helper()
	parsed, err := x509.ParseCertificate(cert.Raw)
	if err != nil || !bytes.Equal(parsed.Raw, cert.Raw) {
		t.Fatalf("%s is not a complete DER certificate: %v", label, err)
	}
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.Raw, &envelope)
	if err != nil || len(rest) != 0 {
		t.Fatalf("%s has invalid outer DER: %v", label, err)
	}
	realCheckAlgorithmIdentifier(t, label+" signature", envelope.Algorithm, expected)
	if envelope.Signature.BitLength != expected.signatureSize*8 ||
		len(cert.Signature) != expected.signatureSize ||
		!bytes.Equal(envelope.Signature.Bytes, cert.Signature) {
		t.Fatalf("%s has an unexpected ML-DSA signature length", label)
	}
	var tbs asn1.RawValue
	rest, err = asn1.Unmarshal(cert.RawTBSCertificate, &tbs)
	if err != nil || len(rest) != 0 || tbs.Tag != asn1.TagSequence {
		t.Fatalf("%s has invalid TBSCertificate DER: %v", label, err)
	}
	fields := tbs.Bytes
	var first asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &first)
	if err != nil {
		t.Fatal(err)
	}
	if first.Class == asn1.ClassContextSpecific && first.Tag == 0 {
		fields, err = asn1.Unmarshal(fields, &first)
		if err != nil {
			t.Fatal(err)
		}
	}
	if first.Tag != asn1.TagInteger {
		t.Fatalf("%s has no serial number before its signature algorithm", label)
	}
	var tbsAlgorithm pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(fields, &tbsAlgorithm); err != nil {
		t.Fatalf("%s has no TBSCertificate signature algorithm: %v", label, err)
	}
	realCheckAlgorithmIdentifier(t, label+" TBS signature", tbsAlgorithm, expected)
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err = asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 {
		t.Fatalf("%s has invalid SubjectPublicKeyInfo DER: %v", label, err)
	}
	realCheckAlgorithmIdentifier(t, label+" public key", spki.Algorithm, expected)
	public, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || public == nil || len(public.Bytes()) != expected.publicSize ||
		spki.PublicKey.BitLength != expected.publicSize*8 ||
		!bytes.Equal(spki.PublicKey.Bytes, public.Bytes()) {
		t.Fatalf("%s has an unexpected ML-DSA public key length", label)
	}
}

func realCertificateExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) *pkix.Extension {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(oid) {
			return &extension
		}
	}
	return nil
}

func realReadRoot(t *testing.T, rootFile string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" {
		t.Fatal("root file is not one PEM certificate")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func realCheckIssuedEncodingAndRefusals(t *testing.T, leaf, issuer *x509.Certificate,
	rootFile, profile string) {
	t.Helper()
	expected := realEncodingForProfile(t, profile)
	root := realReadRoot(t, rootFile)
	for _, item := range []struct {
		name string
		cert *x509.Certificate
	}{
		{"root", root},
		{"intermediate", issuer},
		{"issued", leaf},
	} {
		realCheckCertificateDER(t, item.name, item.cert, expected)
	}
	constraintsOID := asn1.ObjectIdentifier{2, 5, 29, 19}
	keyUsageOID := asn1.ObjectIdentifier{2, 5, 29, 15}
	for index, cert := range []*x509.Certificate{root, issuer} {
		constraints := realCertificateExtension(cert, constraintsOID)
		usage := realCertificateExtension(cert, keyUsageOID)
		expectedPathLen := 1 - index
		if !cert.IsCA || !cert.BasicConstraintsValid ||
			cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
			cert.MaxPathLen != expectedPathLen ||
			len(cert.SubjectKeyId) == 0 ||
			constraints == nil || !constraints.Critical ||
			usage == nil || !usage.Critical ||
			len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 0 {
			t.Fatal("CA certificate is missing required constraints or extensions")
		}
	}
	for _, cert := range []*x509.Certificate{root, issuer, leaf} {
		if cert.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageDataEncipherment|
			x509.KeyUsageKeyAgreement) != 0 {
			t.Fatal("ML-DSA certificate has an encipherment or key agreement usage")
		}
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.UnknownExtKeyUsage) != 0 ||
		!realHasExtendedUsage(leaf, x509.ExtKeyUsageServerAuth) ||
		len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "example.test" ||
		!bytes.Equal(leaf.AuthorityKeyId, issuer.SubjectKeyId) ||
		!bytes.Equal(issuer.AuthorityKeyId, root.SubjectKeyId) ||
		realCertificateExtension(leaf, asn1.ObjectIdentifier{2, 5, 29, 17}) == nil {
		t.Fatal("issued certificate has unexpected usage, SAN or issuer identifiers")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		t.Fatal(err)
	}
	if err := issuer.CheckSignatureFrom(root); err != nil {
		t.Fatal(err)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		t.Fatal(err)
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: x509.NewCertPool(), Intermediates: intermediates, DNSName: "example.test",
	}); err == nil {
		t.Fatal("issued certificate verified without its trust anchor")
	}
	if err := leaf.CheckSignatureFrom(root); err == nil {
		t.Fatal("issued certificate verified under the wrong issuer")
	}
	t.Logf("real DER, OID, size, extension and chain refusals %s: PASS", profile)
}

func realHasExtendedUsage(cert *x509.Certificate, expected x509.ExtKeyUsage) bool {
	for _, usage := range cert.ExtKeyUsage {
		if usage == expected {
			return true
		}
	}
	return false
}

func realCheckCRLEncodingAndRefusals(t *testing.T, crl *x509.RevocationList,
	crlDER []byte, issuer *x509.Certificate, rootFile, profile string) {
	t.Helper()
	expected := realEncodingForProfile(t, profile)
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(crlDER, &envelope)
	if err != nil || len(rest) != 0 {
		t.Fatalf("CRL has invalid DER: %v", err)
	}
	realCheckAlgorithmIdentifier(t, "CRL signature", envelope.Algorithm, expected)
	if envelope.TBS.Tag != asn1.TagSequence {
		t.Fatal("CRL has no TBSCertList sequence")
	}
	fields := envelope.TBS.Bytes
	var first asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &first)
	if err != nil {
		t.Fatalf("CRL has invalid TBSCertList fields: %v", err)
	}
	if first.Tag != asn1.TagInteger {
		fields = envelope.TBS.Bytes
	}
	var tbsAlgorithm pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(fields, &tbsAlgorithm); err != nil {
		t.Fatalf("CRL has no TBSCertList signature algorithm: %v", err)
	}
	realCheckAlgorithmIdentifier(t, "CRL TBS signature", tbsAlgorithm, expected)
	if envelope.Signature.BitLength != expected.signatureSize*8 ||
		len(crl.Signature) != expected.signatureSize ||
		!bytes.Equal(envelope.Signature.Bytes, crl.Signature) ||
		!bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) ||
		crl.Number == nil || crl.Number.Sign() < 0 ||
		!crl.ThisUpdate.Before(crl.NextUpdate) {
		t.Fatal("CRL has unexpected signature size or issuer identifier")
	}
	root := realReadRoot(t, rootFile)
	if err := crl.CheckSignatureFrom(root); err == nil {
		t.Fatal("CRL verified under the wrong issuer")
	}
	tampered := append([]byte(nil), crlDER...)
	tampered[len(tampered)-1] ^= 1
	modified, err := x509util.ParseRevocationList(tampered)
	if err == nil && modified.CheckSignatureFrom(issuer) == nil {
		t.Fatal("CRL with a modified signature verified")
	}
	t.Logf("real CRL DER, OID and revocation refusals %s: PASS", profile)
}
