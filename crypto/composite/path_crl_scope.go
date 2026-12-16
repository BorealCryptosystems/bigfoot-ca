package composite

// The original VerifyChain API accepts only one complete direct CRL per
// certificate. These adapters keep that contract while the structured
// revocation API handles the other RFC 5280 modes.
func readPathCRLDistributionPoints(der []byte, limits DERLimits) ([]string, error) {
	points, err := readExtendedCRLDistributionPoints(der, limits)
	if err != nil {
		return nil, err
	}
	return directCRLDistributionNames(points, limits)
}

func directCRLDistributionNames(points []pathCRLPoint, limits DERLimits) ([]string, error) {
	var names []string
	for _, point := range points {
		if point.hasReasons || len(point.crlIssuer) != 0 ||
			len(point.relativeRDN) != 0 || len(point.names) == 0 {
			return nil, ErrChain
		}
		for _, name := range point.names {
			if name.tag != 0x86 {
				return nil, ErrChain
			}
			names = append(names, string(name.value))
			if len(names) > limits.MaxElements {
				return nil, ErrChain
			}
		}
	}
	return names, nil
}

func readPathIssuingDistributionPoint(der []byte, child pathCertificate, limits DERLimits) error {
	point, err := readExtendedCRLIssuingPoint(der, limits)
	if err != nil || point.indirect || point.hasReasons ||
		len(point.relativeRDN) != 0 || point.onlyUser && child.isCA ||
		point.onlyCA && !child.isCA ||
		len(point.names) == 0 && !point.onlyUser && !point.onlyCA {
		return ErrChain
	}
	if len(point.names) == 0 {
		return nil
	}
	if len(child.crlDistributionPoints) == 0 {
		return ErrChain
	}
	matched := false
	for _, name := range point.names {
		if name.tag != 0x86 {
			return ErrChain
		}
		for _, distribution := range child.crlDistributionPoints {
			if string(name.value) == distribution {
				matched = true
			}
		}
	}
	if !matched {
		return ErrChain
	}
	return nil
}
