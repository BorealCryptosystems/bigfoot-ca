// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// MarshalUnsignedIssuerCRL constructs the exact DER TBSCertList for a direct
// full list with the issuer's default signing algorithm. It accepts positive
// numbers, modern entries and whole-second dates. It neither establishes
// issuer trust nor grants permission to sign. The returned bytes are owned
// by the caller and can be committed to a one-shot publication reservation.
func MarshalUnsignedIssuerCRL(template *x509.RevocationList, issuerDER []byte) ([]byte, error) {
	limits := kemLimits()
	if template == nil || template.Number == nil || template.Number.Sign() <= 0 ||
		template.ThisUpdate.Nanosecond() != 0 || template.NextUpdate.Nanosecond() != 0 ||
		!template.NextUpdate.After(template.ThisUpdate) || len(template.RevokedCertificates) != 0 ||
		len(template.RevokedCertificateEntries) > limits.MaxElements || len(template.ExtraExtensions) > 1 {
		return nil, ErrDER
	}
	// The only optional extension is a critical, direct, unpartitioned
	// issuing distribution point. AKI and CRLNumber are supplied internally.
	if len(template.ExtraExtensions) == 1 {
		ext := template.ExtraExtensions[0]
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) || !ext.Critical {
			return nil, ErrDER
		}
		idp, err := readExtendedCRLIssuingPoint(ext.Value, limits)
		if err != nil || idp.indirect || idp.onlyUser || idp.onlyCA || idp.hasReasons ||
			len(idp.relativeRDN) != 0 || len(idp.names) != 1 || idp.names[0].tag != 0x86 {
			return nil, ErrDER
		}
	}
	if template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return nil, ErrDER
	}
	seen := make(map[string]bool, len(template.RevokedCertificateEntries))
	for _, entry := range template.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 || entry.SerialNumber.BitLen() > 159 {
			return nil, ErrDER
		}
		serial := entry.SerialNumber.String()
		if seen[serial] {
			return nil, ErrDER
		}
		seen[serial] = true
		// removeFromCRL is only valid in a delta CRL.
		if entry.ReasonCode == 8 || entry.RevocationTime.After(template.ThisUpdate) ||
			entry.RevocationTime.Nanosecond() != 0 || len(entry.ExtraExtensions) != 0 {
			return nil, ErrDER
		}
	}
	parent, err := parseMixedNode(issuerDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	issuer, err := readPathCertificate(parent, limits)
	if err != nil || !issuer.isCA || !issuer.keyUsagePresent || !issuer.canSignCert ||
		!issuer.canSignCRL || !issuer.validAt(template.ThisUpdate) || len(issuer.subjectKeyID) == 0 {
		return nil, ErrChain
	}
	algorithm, err := issuerCRLAlgorithm(parent)
	if err != nil {
		return nil, err
	}
	limits.MaxBytes = MaxCompositeCRLDERBytes
	tbs, err := buildRevocationListTBS(template, issuer.subject, issuer.subjectKeyID, algorithm, limits)
	if err != nil {
		return nil, err
	}
	// Reserve the two outer elements (SEQUENCE and signature BIT STRING)
	// and the second AlgorithmIdentifier in the verifier's DER budget.
	count := 2
	if validateElements(tbs, 2, limits, &count, true) != nil ||
		validateElements(algorithm, 2, limits, &count, true) != nil {
		return nil, ErrDER
	}
	return tbs, nil
}

func issuerCRLAlgorithm(parent pathSignedCertificate) ([]byte, error) {
	if profile := parent.subjectProfile(); profile != 0 {
		return algorithmDER(profile)
	}
	if key, ok := parent.subjectKey.(*slhdsa.PublicKey); ok {
		return slhAlgorithmDER(key.Profile())
	}
	algorithm, _, err := slhSubjectIssuerAlgorithm(parent.subjectKey, x509.UnknownSignatureAlgorithm)
	if err != nil {
		return nil, ErrDER
	}
	return asn1.Marshal(algorithm)
}
