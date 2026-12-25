// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

// IssuerParentStatus verifies the issuer path from the pinned anchor and
// authenticates a direct full CRL from the immediate parent of the final CA.
// It does not establish the revocation status of other ancestors.
func IssuerParentStatus(anchor []byte, path [][]byte, der []byte, options ChainOptions) (RevocationStatus, error) {
	if len(path) == 0 || len(der) == 0 || len(der) > MaxCompositeCRLDERBytes || options.MaxCRLs < 1 {
		return RevocationUnknown, ErrChain
	}
	result := RevocationUnknown
	_, err := verifyPathNodes(anchor, path, options, pathIssuer, true, true,
		func(i int, certs []pathSignedCertificate, views []pathCertificate) error {
			if i != len(path) {
				return nil
			}
			if !views[i].directCRLCompatible || !views[i].keyUsagePresent || !views[i].canSignCert || !views[i].canSignCRL {
				return ErrChain
			}
			issuer := certs[i-1]
			allowSLH := issuer.subjectProfile() == 0
			options.DERLimits.MaxBytes = MaxCompositeCRLDERBytes
			view, err := readPathCRLForMode(der, options, allowSLH)
			if err != nil || !view.versionTwo || view.number == nil || !options.Time.Before(view.nextUpdate) {
				return ErrChain
			}
			result, err = directCRLStatusFromView(view, views[i], views[i-1], issuer, options, allowSLH)
			return err
		})
	if err != nil || result == RevocationUnknown {
		return RevocationUnknown, ErrChain
	}
	return result, nil
}
