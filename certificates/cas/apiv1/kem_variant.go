// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"bytes"
	"crypto/x509"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

type kemCertificate struct {
	profile mlkem.Profile
	limits  composite.DERLimits
}

func (kemCertificate) certificateVariant() {}

// ParseKEMCertificate retains exact RFC 9935 leaf DER after bounded parsing.
// The caller must separately verify the issuer signature and chain, the
// original ACME order binding, revocation state, and authorization.
func ParseKEMCertificate(der []byte, profile mlkem.Profile,
	limits composite.DERLimits,
) (X509Certificate, error) {
	_, key, err := composite.ParseKEMSubjectCertificate(der, limits)
	if err != nil || key.Profile() != profile {
		return X509Certificate{}, ErrX509Variant
	}
	return X509Certificate{
		variant: kemCertificate{profile: profile, limits: limits},
		rawDER:  bytes.Clone(der),
	}, nil
}

// KEM returns an independent Go X.509 parse and ML-KEM subject key. Go keeps
// the unknown subject algorithm's raw SPKI; the parsed key here comes from the
// RFC 9935 parser. No signature or trust verification is implied.
func (certificate X509Certificate) KEM() (
	*x509.Certificate, *mlkem.PublicKey, error,
) {
	variant, ok := certificate.variant.(kemCertificate)
	if !ok {
		return nil, nil, ErrX509Variant
	}
	parsed, key, err := composite.ParseKEMSubjectCertificate(
		certificate.rawDER, variant.limits)
	if err != nil || key.Profile() != variant.profile {
		return nil, nil, fmt.Errorf("%w: invalid ML-KEM certificate", ErrX509Variant)
	}
	return parsed, key, nil
}
