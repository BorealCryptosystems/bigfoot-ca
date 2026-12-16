// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// ErrKEMIssuance reports an invalid RFC 9935 leaf, issuer or DER encoding.
var ErrKEMIssuance = errors.New("invalid ML-KEM certificate issuance")

// CreateKEMSubjectCertificateFromIssuer signs an RFC 9935 ML-KEM leaf with
// an existing RSA, ECDSA, Ed25519 or ML-DSA issuer. The subject key cannot
// sign; authorization and possession are the caller's responsibility.
// issuerDER must be the exact issuer certificate bound to signer.Public().
func CreateKEMSubjectCertificateFromIssuer(template *x509.Certificate,
	issuerDER []byte, subject *mlkem.PublicKey, signer crypto.Signer,
	limits DERLimits,
) ([]byte, error) {
	if template == nil || len(issuerDER) == 0 || subject == nil || signer == nil ||
		template.IsCA || limits.check(0) != nil ||
		template.KeyUsage != 0 && template.KeyUsage != x509.KeyUsageKeyEncipherment {
		return nil, ErrKEMIssuance
	}
	if ValidateSLHCertificateNames(template, limits) != nil {
		return nil, ErrKEMIssuance
	}
	issuer, err := parsePathSignedCertificate(issuerDER, limits, true)
	if err != nil || issuer.composite != nil {
		return nil, ErrKEMIssuance
	}
	issuerMetadata := issuer.classical
	if issuer.slh != nil {
		issuerMetadata = issuer.slh.metadata
	}
	if issuerMetadata == nil {
		return nil, ErrKEMIssuance
	}
	issuerSPKI, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(issuerSPKI,
		issuerMetadata.RawSubjectPublicKeyInfo) {
		return nil, ErrKEMIssuance
	}
	issuerView, err := readPathCertificate(issuer, limits)
	if err != nil || !issuerView.isCA ||
		issuerView.keyUsagePresent && !issuerView.canSignCert ||
		issuerView.pqcSubject && !issuerView.keyUsagePresent {
		return nil, ErrKEMIssuance
	}
	signatureAlgorithm, signOptions, err := slhSubjectIssuerAlgorithm(
		signer.Public(), template.SignatureAlgorithm)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	algorithmDER, err := asn1.Marshal(signatureAlgorithm)
	if err != nil || limits.check(len(algorithmDER)) != nil {
		return nil, ErrKEMIssuance
	}
	spki, err := mlkem.MarshalSPKI(subject)
	if err != nil || validateDER(spki, limits) != nil {
		return nil, ErrKEMIssuance
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	issuerName, err := marshalName(issuerMetadata.RawSubject,
		issuerMetadata.Subject, limits)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	validity, err := marshalValidity(template.NotBefore, template.NotAfter, limits)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	authorityKeyID := template.AuthorityKeyId
	if len(issuerMetadata.SubjectKeyId) != 0 {
		authorityKeyID = issuerMetadata.SubjectKeyId
	}
	if limits.check(len(template.SubjectKeyId)) != nil ||
		limits.check(len(authorityKeyID)) != nil {
		return nil, ErrKEMIssuance
	}
	extensions, err := buildCertificateExtensions(template,
		bytes.Equal(subjectName, []byte{0x30, 0x00}),
		template.SubjectKeyId, authorityKeyID, limits)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	parts := [][]byte{
		{0xa0, 0x03, 0x02, 0x01, 0x02},
		serial,
		algorithmDER,
		issuerName,
		validity,
		subjectName,
		spki,
	}
	if len(extensions) != 0 {
		if derTLVSize(len(extensions)) > limits.MaxBytes {
			return nil, ErrKEMIssuance
		}
		parts = append(parts, wrapDER(0xa3, extensions))
	}
	tbs, err := boundedSequence(limits, parts...)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	message := tbs
	if hash := signOptions.HashFunc(); hash != 0 {
		if !hash.Available() {
			return nil, ErrKEMIssuance
		}
		hasher := hash.New()
		if _, err := hasher.Write(tbs); err != nil {
			return nil, ErrKEMIssuance
		}
		message = hasher.Sum(nil)
	}
	signature, err := signer.Sign(rand.Reader, message, signOptions)
	if err != nil || limits.check(len(signature)) != nil {
		return nil, ErrKEMIssuance
	}
	signatureDER := wrapDER(0x03, append([]byte{0}, signature...))
	encoded, err := boundedSequence(limits, tbs, algorithmDER, signatureDER)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	child, _, err := ParseKEMSubjectCertificate(encoded, limits)
	if err != nil || !bytes.Equal(child.RawSubjectPublicKeyInfo, spki) ||
		child.CheckSignatureFrom(issuerMetadata) != nil {
		return nil, ErrKEMIssuance
	}
	return encoded, nil
}

// ParseKEMSubjectCertificate bounds and parses a DER certificate with an RFC
// 9935 ML-KEM subject. Parsing does not establish issuer trust or PoP.
func ParseKEMSubjectCertificate(der []byte, limits DERLimits) (
	*x509.Certificate, *mlkem.PublicKey, error,
) {
	if validateDER(der, limits) != nil {
		return nil, nil, ErrKEMIssuance
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil || certificate.IsCA || !validKEMKeyUsage(certificate) {
		return nil, nil, ErrKEMIssuance
	}
	key, err := mlkem.ParseSPKI(certificate.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	return certificate, key, nil
}

func validKEMKeyUsage(certificate *x509.Certificate) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			return certificate.KeyUsage == x509.KeyUsageKeyEncipherment
		}
	}
	return true
}
