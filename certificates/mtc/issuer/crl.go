// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// CRLBounds returns the configured output and entry bounds for direct CRLs.
func (issuer *Issuer) CRLBounds() (int, int) {
	if issuer == nil {
		return 0, 0
	}
	return issuer.trust.MaxCRLBytes, issuer.trust.MaxCRLEntries
}

// ValidateCRLIssuer checks the configured certificate before a revocation
// record is written. It does not reserve CRL capacity or change persistent
// state; GenerateMTCCRL still validates the certificate at signing time.
func (issuer *Issuer) ValidateCRLIssuer(caDER []byte) error {
	if issuer == nil || len(caDER) == 0 ||
		len(caDER) > issuer.trust.Limits.MaxCertificateBytes {
		return ErrInvalid
	}
	_, err := certificate.ValidateRevocationIssuer(caDER,
		issuer.trust.CAID, issuer.trust.CAPublic)
	return err
}

// CreateDirectCRL signs a complete direct CRL with the configured MTC CA
// key. The issuer certificate must come from trusted CA configuration.
// Revocation records and CRL numbering belong to the authority AuthDB.
func (issuer *Issuer) CreateDirectCRL(caDER []byte,
	list *x509.RevocationList,
) ([]byte, error) {
	maxBytes, maxEntries := issuer.CRLBounds()
	if issuer != nil && issuer.effects != nil &&
		maxBytes > certificate.MaxSQLCRLDERBytes {
		maxBytes = certificate.MaxSQLCRLDERBytes
	}
	if issuer == nil || list == nil || len(caDER) == 0 ||
		len(caDER) > issuer.trust.Limits.MaxCertificateBytes ||
		maxBytes <= 0 || maxEntries <= 0 ||
		len(list.RevokedCertificateEntries) > maxEntries {
		return nil, ErrInvalid
	}
	ca, err := certificate.ValidateRevocationIssuer(
		caDER, issuer.trust.CAID, issuer.trust.CAPublic)
	if err != nil {
		return nil, err
	}
	if list.ThisUpdate.Before(ca.NotBefore) ||
		list.ThisUpdate.After(ca.NotAfter) ||
		list.NextUpdate.After(ca.NotAfter) {
		return nil, ErrInvalid
	}
	var der []byte
	if issuer.effects != nil {
		der, err = issuer.view.SignDirectCRLFenced(issuer.effects,
			ca, list, maxBytes, maxEntries)
	} else {
		der, err = issuer.view.SignDirectCRL(ca, list)
	}
	if err != nil {
		return nil, err
	}
	if len(der) > maxBytes {
		return nil, ErrInvalid
	}
	parsed, err := x509.ParseRevocationList(der)
	if err != nil || parsed.CheckSignatureFrom(ca) != nil {
		return nil, ErrInvalid
	}
	return der, nil
}
