// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"bytes"
	"crypto/x509"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type mixedCertificate struct {
	limits composite.DERLimits
}

func (mixedCertificate) certificateVariant() {}

// ParseMixedCertificate retains a signing certificate with exactly one
// composite role, either its subject key or its issuer signature. Parsing
// does not authenticate a signer or establish trust in a chain.
func ParseMixedCertificate(der []byte, limits composite.DERLimits) (X509Certificate, error) {
	parsed, err := composite.ParseMixedCertificate(der, limits)
	if err != nil {
		return X509Certificate{}, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	_, pair := parsed.PublicKey.(*composite.PublicKey)
	if pair == composite.HasRFC10073CertificateSignature(der) {
		return X509Certificate{}, ErrX509Variant
	}
	return X509Certificate{
		variant: mixedCertificate{limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// Mixed returns a fresh parse with a typed subject key. For an RFC 10073
// signature use composite.CheckMixedIssuer, not x509.CheckSignatureFrom.
func (certificate X509Certificate) Mixed() (*x509.Certificate, error) {
	variant, ok := certificate.variant.(mixedCertificate)
	if !ok {
		return nil, ErrX509Variant
	}
	return composite.ParseMixedCertificate(bytes.Clone(certificate.rawDER), variant.limits)
}

// CompositeIssuer reads the composite subject key of a CA even when the
// parent used a conventional signature. In that case Profile returns zero,
// and the issuer's own signature must be verified against its actual parent.
func (certificate X509Certificate) CompositeIssuer() (*composite.Certificate, error) {
	var limits composite.DERLimits
	switch variant := certificate.variant.(type) {
	case compositeCertificate:
		limits = variant.limits
	case mixedCertificate:
		limits = variant.limits
	default:
		return nil, ErrX509Variant
	}
	issuer, err := composite.ParseCompositeIssuer(bytes.Clone(certificate.rawDER), limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrX509Variant, err)
	}
	metadata, err := issuer.Metadata()
	if err != nil || !metadata.IsCA || !metadata.BasicConstraintsValid || metadata.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrX509Variant
	}
	return issuer, nil
}

// ParseSigningChainMember retains a CA's full signing representation.
// Selecting a parser is independent of authorizing a path to an anchor.
func ParseSigningChainMember(der []byte, limits composite.DERLimits) (X509Certificate, error) {
	if len(der) == 0 || len(der) > limits.MaxBytes {
		return X509Certificate{}, ErrX509Variant
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return X509Certificate{}, ErrX509Variant
	}
	if _, err := composite.ParseSubjectPublicKeyInfo(cert.RawSubjectPublicKeyInfo, limits); err == nil {
		return ParseCompositeChainMember(der, limits)
	}
	if composite.HasRFC10073CertificateSignature(der) {
		return ParseMixedCertificate(der, limits)
	}
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return ParseSLHCertificate(der, limits)
	}
	return ParseClassicCertificate(der)
}
