package composite

import "bytes"

func pathCRLSignerMatches(view pathCRLView, signer *Certificate,
	signerView pathCertificate, indirect bool,
) bool {
	return pathCRLSignerMatchesForMode(view,
		pathSignedCertificate{composite: signer}, signerView, indirect, false)
}

func pathCRLSignerMatchesForMode(view pathCRLView, signer pathSignedCertificate,
	signerView pathCertificate, indirect, allowSLH bool,
) bool {
	if !signerView.keyUsagePresent || !signerView.canSignCRL ||
		!allowSLH && view.list.Profile() != signerView.profile ||
		!pathDNEqual(view.issuer, signerView.subject) ||
		view.list.verifySignature(signer) != nil {
		return false
	}
	if view.versionTwo && !view.authorityKey.matches(signerView) {
		return false
	}
	if indirect {
		return view.idp != nil && view.idp.indirect
	}
	return view.idp == nil || !view.idp.indirect
}

func pathCRLDeltaMatches(base, delta pathCRLView) bool {
	return base.number != nil && delta.number != nil && delta.deltaBase != nil &&
		base.number.Cmp(delta.deltaBase) >= 0 && base.number.Cmp(delta.number) < 0 &&
		bytes.Equal(base.issuer, delta.issuer) &&
		bytes.Equal(base.authorityKeyDER, delta.authorityKeyDER) &&
		bytes.Equal(base.idpDER, delta.idpDER)
}

func pathCRLCoverage(view pathCRLView, child, issuer pathCertificate,
	indirect bool, limits DERLimits, nameWork *int,
) (pathReasonMask, error) {
	if view.idp != nil && (view.idp.onlyUser && child.isCA ||
		view.idp.onlyCA && !child.isCA) {
		return 0, ErrChain
	}
	points := child.crlPoints
	if len(points) == 0 {
		if indirect {
			return 0, ErrChain
		}
		points = []pathCRLPoint{{reasons: pathAllReasons}}
	}
	var covered pathReasonMask
	for _, point := range points {
		if indirect {
			if !bytes.Equal(point.crlIssuer, view.issuer) {
				continue
			}
		} else if len(point.crlIssuer) != 0 || !pathDNEqual(view.issuer, issuer.subject) {
			continue
		}
		matched, err := pathCRLPointMatches(point, view.idp, child.issuer,
			view.issuer, limits, nameWork)
		if err != nil {
			return 0, err
		}
		if !matched {
			continue
		}
		reasons := point.reasons
		if view.idp != nil {
			reasons &= view.idp.reasons
		}
		covered |= reasons
	}
	if covered == 0 {
		return 0, ErrChain
	}
	return covered, nil
}

func pathCRLPointMatches(point pathCRLPoint, idp *pathCRLIssuingPoint,
	certificateIssuer, crlIssuer []byte, limits DERLimits, nameWork *int,
) (bool, error) {
	if idp == nil || len(idp.names) == 0 && len(idp.relativeRDN) == 0 {
		return true, nil
	}
	pointNames := point.names
	if len(point.relativeRDN) != 0 {
		base := certificateIssuer
		if len(point.crlIssuer) != 0 {
			base = point.crlIssuer
		}
		name, err := pathCRLRelativeName(base, point.relativeRDN, limits)
		if err != nil {
			return false, err
		}
		pointNames = []pathName{{tag: 0xa4, value: name}}
	} else if len(pointNames) == 0 && len(point.crlIssuer) != 0 {
		pointNames = []pathName{{tag: 0xa4, value: point.crlIssuer}}
	}
	idpNames := idp.names
	if len(idp.relativeRDN) != 0 {
		name, err := pathCRLRelativeName(crlIssuer, idp.relativeRDN, limits)
		if err != nil {
			return false, err
		}
		idpNames = []pathName{{tag: 0xa4, value: name}}
	}
	for _, name := range pointNames {
		for _, issued := range idpNames {
			if *nameWork <= 0 {
				return false, ErrChain
			}
			*nameWork = *nameWork - 1
			if name.tag == issued.tag && bytes.Equal(name.value, issued.value) {
				return true, nil
			}
		}
	}
	return false, nil
}

func pathCRLRelativeName(base, rdn []byte, limits DERLimits) ([]byte, error) {
	parts, err := splitSequence(base)
	if err != nil || len(parts) == 0 {
		return nil, ErrChain
	}
	if limits.check(len(rdn)) != nil || len(base) > limits.MaxBytes-len(rdn) {
		return nil, ErrChain
	}
	encoded := make([][]byte, 0, len(parts)+1)
	for _, part := range parts {
		encoded = append(encoded, part.full)
	}
	encoded = append(encoded, rdn)
	name, err := sequence(encoded...)
	if err != nil || validateDER(name, limits) != nil || validateName(name) != nil {
		return nil, ErrChain
	}
	return name, nil
}
