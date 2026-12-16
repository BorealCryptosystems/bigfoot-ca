// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"encoding/asn1"
)

// ValidateSLHCertificateNames checks that a certificate template's subject
// and subject alternative names can be read by the SLH X.509 path verifier.
// ExtraExtensions takes precedence over generated subject alternative names,
// as it does during issuance. The caller retains the template; limits bound
// DER size, depth, and elements. Invalid names return ErrSLHIssuance. This
// check does not authorize issuance or validate an issuer's trust path.
func ValidateSLHCertificateNames(template *x509.Certificate,
	limits DERLimits,
) error {
	if template == nil || limits.check(0) != nil {
		return ErrSLHIssuance
	}
	subjectDER, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return ErrSLHIssuance
	}
	if _, _, err := readPathSubjectNames(subjectDER, limits); err != nil {
		return ErrSLHIssuance
	}
	var sanDER []byte
	sanPresent := false
	for _, extension := range template.ExtraExtensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			sanDER = extension.Value
			sanPresent = true
			break
		}
	}
	if !sanPresent && len(template.DNSNames)+len(template.EmailAddresses)+
		len(template.IPAddresses)+len(template.URIs) != 0 {
		sanDER, err = marshalGeneralNames(template.DNSNames,
			template.EmailAddresses, template.IPAddresses, template.URIs, limits)
		if err != nil {
			return ErrSLHIssuance
		}
		sanPresent = true
	}
	if sanPresent {
		if _, err := readPathNames(sanDER, limits); err != nil {
			return ErrSLHIssuance
		}
	}
	return nil
}
