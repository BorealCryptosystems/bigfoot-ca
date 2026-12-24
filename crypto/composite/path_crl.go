package composite

var (
	pathCRLNumberOID            = []byte{0x06, 0x03, 0x55, 0x1d, 0x14}
	pathCRLReasonOID            = []byte{0x06, 0x03, 0x55, 0x1d, 0x15}
	pathCRLInvalidityOID        = []byte{0x06, 0x03, 0x55, 0x1d, 0x18}
	pathCRLDeltaOID             = []byte{0x06, 0x03, 0x55, 0x1d, 0x1b}
	pathCRLIssuingPointOID      = []byte{0x06, 0x03, 0x55, 0x1d, 0x1c}
	pathCRLCertificateIssuerOID = []byte{0x06, 0x03, 0x55, 0x1d, 0x1d}
)

func checkDirectCRL(encoded []byte, child, issuer pathCertificate, issuerCertificate *Certificate, options ChainOptions) error {
	return checkDirectCRLForMode(encoded, child, issuer,
		pathSignedCertificate{composite: issuerCertificate}, options, false)
}

func checkDirectCRLForMode(encoded []byte, child, issuer pathCertificate,
	issuerCertificate pathSignedCertificate, options ChainOptions, allowSLH bool,
) error {
	status, err := directCRLStatusForMode(encoded, child, issuer, issuerCertificate, options, allowSLH)
	if err != nil || status != RevocationGood {
		return ErrChain
	}
	return nil
}

func directCRLStatusForMode(encoded []byte, child, issuer pathCertificate,
	issuerCertificate pathSignedCertificate, options ChainOptions, allowSLH bool,
) (RevocationStatus, error) {
	if !issuer.keyUsagePresent || !issuer.canSignCRL {
		return RevocationUnknown, ErrChain
	}
	view, err := readPathCRLForMode(encoded, options, allowSLH)
	if err != nil {
		return RevocationUnknown, ErrChain
	}
	return directCRLStatusFromView(view, child, issuer, issuerCertificate, options, allowSLH)
}

func directCRLStatusFromView(view pathCRLView, child, issuer pathCertificate,
	issuerCertificate pathSignedCertificate, options ChainOptions, allowSLH bool,
) (RevocationStatus, error) {
	if view.deltaBase != nil ||
		!allowSLH && view.list.Profile() != issuer.profile ||
		!pathDNEqual(view.issuer, issuer.subject) ||
		view.list.verifySignature(issuerCertificate) != nil {
		return RevocationUnknown, ErrChain
	}
	if view.versionTwo && !view.authorityKey.matches(issuer) {
		return RevocationUnknown, ErrChain
	}
	if view.idp != nil &&
		readPathIssuingDistributionPoint(view.idpDER, child, options.DERLimits) != nil {
		return RevocationUnknown, ErrChain
	}
	if _, revoked := view.hasEntry(view.issuer, child.serial); revoked {
		return RevocationRevoked, nil
	}
	return RevocationGood, nil
}
