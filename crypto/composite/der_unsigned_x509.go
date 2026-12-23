// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
)

// MarshalUnsignedX509Template serializes a policy-approved X.509 template
// without invoking a signer. It shares the bounded extension encoder used by
// composite certificates; protocols with a nontraditional signature field
// can append their own signature structure afterwards. The caller owns the
// issuer Name, SPKI, algorithm identifier, and serial number.
func MarshalUnsignedX509Template(template *x509.Certificate, issuerName, subjectSPKI,
	algorithm []byte, serial uint64, limits DERLimits,
) ([]byte, error) {
	if serial == 0 {
		return nil, ErrDER
	}
	serialDER, err := asn1.Marshal(new(big.Int).SetUint64(serial))
	if err != nil {
		return nil, ErrDER
	}
	return marshalUnsignedTemplate(template, issuerName, subjectSPKI, algorithm, serialDER, limits)
}

func marshalUnsignedTemplate(template *x509.Certificate, issuerName, subjectSPKI,
	algorithm, serialDER []byte, limits DERLimits,
) ([]byte, error) {
	if template == nil || limits.check(0) != nil ||
		len(issuerName) == 0 || len(subjectSPKI) == 0 || len(algorithm) == 0 ||
		validateDER(issuerName, limits) != nil || validateName(issuerName) != nil ||
		validateDER(subjectSPKI, limits) != nil ||
		validateDER(algorithm, limits) != nil ||
		template.IsCA && !template.BasicConstraintsValid {
		return nil, ErrDER
	}
	var spki struct {
		Algorithm asn1.RawValue
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(subjectSPKI, &spki); err != nil || len(rest) != 0 ||
		len(spki.Algorithm.FullBytes) == 0 || spki.Key.BitLength == 0 {
		return nil, ErrDER
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, err
	}
	validity, err := marshalValidity(template.NotBefore, template.NotAfter, limits)
	if err != nil {
		return nil, err
	}
	subjectKeyID := template.SubjectKeyId
	if len(subjectKeyID) == 0 && template.IsCA {
		hash := sha256.Sum256(subjectSPKI)
		subjectKeyID = hash[:20]
	}
	if limits.check(len(subjectKeyID)) != nil ||
		limits.check(len(template.AuthorityKeyId)) != nil {
		return nil, ErrDER
	}
	extensions, err := buildCertificateExtensions(template,
		len(subjectName) == 2 && subjectName[0] == 0x30 && subjectName[1] == 0,
		subjectKeyID, template.AuthorityKeyId, limits)
	if err != nil {
		return nil, err
	}
	parts := [][]byte{
		{0xa0, 0x03, 0x02, 0x01, 0x02},
		serialDER,
		algorithm,
		issuerName,
		validity,
		subjectName,
		subjectSPKI,
	}
	if len(extensions) != 0 {
		if derTLVSize(len(extensions)) > limits.MaxBytes {
			return nil, ErrDER
		}
		parts = append(parts, wrapDER(0xa3, extensions))
	}
	return boundedSequence(limits, parts...)
}
