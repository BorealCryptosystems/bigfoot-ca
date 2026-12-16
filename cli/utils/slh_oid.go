// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// SLHCertificateOID detects an RFC 9909 algorithm in a DER certificate's
// signature or subject key. It is only a routing probe, never validation.
func SLHCertificateOID(der []byte) bool {
	var envelope struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &envelope); err != nil || len(rest) != 0 {
		return false
	}
	if _, err := slhdsa.ProfileByOID(envelope.Algorithm.Algorithm); err == nil {
		return true
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	var subject struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(certificate.RawSubjectPublicKeyInfo,
		&subject); err != nil || len(rest) != 0 {
		return false
	}
	_, err = slhdsa.ProfileByOID(subject.Algorithm.Algorithm)
	return err == nil
}
