// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateSLHRevocationListFromIssuer directly builds and signs a CRL from the
// Step-CA template. The same issuer DER, signer binding, key usage, AKI and
// serial rules of the existing path verifier apply. No CRL is fetched or
// persisted by this function.
// The signer may be local or a genuinely capable crypto.Signer provider.
func CreateSLHRevocationListFromIssuer(template *x509.RevocationList,
	issuerDER []byte, signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	if template == nil || signer == nil || limits.check(0) != nil {
		return nil, ErrSLHIssuance
	}
	issuerKey, ok := signer.Public().(*slhdsa.PublicKey)
	if !ok || issuerKey == nil {
		return nil, ErrSLHIssuance
	}
	issuer, err := parsePathSignedCertificate(issuerDER, limits, true)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	boundKey, ok := issuer.subjectKey.(*slhdsa.PublicKey)
	if !ok || !issuerKey.Equal(boundKey) {
		return nil, ErrSLHIssuance
	}
	view, err := readPathCertificate(issuer, limits)
	if err != nil || !view.keyUsagePresent || !view.canSignCRL ||
		len(view.subjectKeyID) == 0 {
		return nil, ErrSLHIssuance
	}
	algorithm, err := slhAlgorithmDER(issuerKey.Profile())
	if err != nil {
		return nil, ErrSLHIssuance
	}
	tbs, err := buildRevocationListTBS(template, view.subject,
		view.subjectKeyID, algorithm, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	encoded, err := signSLHTBS(tbs, algorithm, issuerKey, signer, limits)
	if err != nil {
		return nil, err
	}
	list, err := parsePathSignedCRL(encoded, limits, true)
	if err != nil || list.verifySignature(issuer) != nil {
		return nil, ErrSLHIssuance
	}
	return encoded, nil
}
