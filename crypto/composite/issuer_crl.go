// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/x509"
	"time"
)

// VerifyIssuerCRL authenticates a complete, direct, unpartitioned CRL under
// an explicitly pinned CA and distribution point at the supplied instant.
// It does not establish trust in the supplied issuer.
func VerifyIssuerCRL(issuerDER, der []byte, point string, at time.Time) (*x509.RevocationList, error) {
	if len(der) == 0 || len(der) > MaxCompositeCRLDERBytes || point == "" || at.IsZero() {
		return nil, ErrChain
	}
	limits := kemLimits()
	parent, err := parseMixedNode(issuerDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	issuer, err := readPathCertificate(parent, limits)
	if err != nil || !issuer.isCA || !issuer.validAt(at) || !issuer.canSignCert || !issuer.canSignCRL {
		return nil, ErrChain
	}
	limits.MaxBytes = MaxCompositeCRLDERBytes
	view, err := readPathCRLForMode(der, ChainOptions{Time: at, DERLimits: limits, MaxCRLs: 1}, parent.subjectProfile() == 0)
	if err != nil || !view.versionTwo || view.number == nil || !at.Before(view.nextUpdate) || view.deltaBase != nil ||
		!pathDNEqual(view.issuer, issuer.subject) || !view.authorityKey.matches(issuer) || view.list.verifySignature(parent) != nil {
		return nil, ErrChain
	}
	idp := view.idp
	if idp == nil || idp.indirect || idp.onlyUser || idp.onlyCA || idp.hasReasons || len(idp.relativeRDN) != 0 ||
		len(idp.names) != 1 || idp.names[0].tag != 0x86 || string(idp.names[0].value) != point {
		return nil, ErrChain
	}
	meta, err := x509.ParseRevocationList(der)
	if err != nil || meta.Number == nil || meta.Number.Cmp(view.number) != 0 {
		return nil, ErrChain
	}
	return meta, nil
}
