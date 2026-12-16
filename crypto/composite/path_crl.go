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
	if !issuer.keyUsagePresent || !issuer.canSignCRL {
		return ErrChain
	}
	view, err := readPathCRLForMode(encoded, options, allowSLH)
	if err != nil || view.deltaBase != nil ||
		!allowSLH && view.list.Profile() != issuer.profile ||
		!pathDNEqual(view.issuer, issuer.subject) ||
		view.list.verifySignature(issuerCertificate) != nil {
		return ErrChain
	}
	if view.versionTwo && !view.authorityKey.matches(issuer) {
		return ErrChain
	}
	if view.idp != nil &&
		readPathIssuingDistributionPoint(view.idpDER, child, options.DERLimits) != nil {
		return ErrChain
	}
	if _, revoked := view.hasEntry(view.issuer, child.serial); revoked {
		return ErrChain
	}
	return nil
}
