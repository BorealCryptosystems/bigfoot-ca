// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
)

// verifyPathCore is the shared path construction, signature and policy loop.
// Composite and SLH callers supply closed certificate variants and revocation
// evaluators; neither route can infer a trust decision from classification.
func verifyPathCore(anchorDER []byte, pathDER [][]byte, options ChainOptions,
	role pathTerminalRole, allowSLH bool,
	checkRevocation func(int, []pathSignedCertificate, []pathCertificate) error,
) ([]pathSignedCertificate, error) {
	return verifyPathNodes(anchorDER, pathDER, options, role, allowSLH, false, checkRevocation)
}

func verifyPathNodes(anchorDER []byte, pathDER [][]byte, options ChainOptions,
	role pathTerminalRole, allowSLH, mixed bool,
	checkRevocation func(int, []pathSignedCertificate, []pathCertificate) error,
) ([]pathSignedCertificate, error) {
	kemPath := role == pathKEM || role == pathKEMIssuer
	unscopedKEM := role == pathKEM && options.Purpose == x509.ExtKeyUsageAny
	if role == pathKEMIssuer {
		role = pathIssuer
	} else if kemPath {
		role = pathEndEntity
	}
	if options.Time.IsZero() ||
		!unscopedKEM && role != pathIssuer && role != pathRenewal && role != pathRevocation &&
			options.Purpose == x509.ExtKeyUsageAny ||
		options.MaxCertificates < 2 || options.MaxCRLs < 1 ||
		role == pathEndEntity && len(pathDER) == 0 ||
		len(pathDER) >= options.MaxCertificates || checkRevocation == nil ||
		options.DERLimits.MaxBytes <= 0 || options.DERLimits.MaxDepth <= 0 ||
		options.DERLimits.MaxElements <= 0 || options.MaxPolicyWork <= 0 || options.MaxNameWork <= 0 {
		return nil, ErrChain
	}
	usageOID, ok := extendedUsageOID(options.Purpose)
	if !ok && role != pathIssuer && role != pathRenewal && role != pathRevocation {
		return nil, ErrChain
	}
	certificates := make([]pathSignedCertificate, 0, len(pathDER)+1)
	views := make([]pathCertificate, 0, len(pathDER)+1)
	seen := make(map[[sha256.Size]byte]struct{}, len(pathDER)+1)
	for i := 0; i <= len(pathDER); i++ {
		encoded := anchorDER
		if i > 0 {
			encoded = pathDER[i-1]
		}
		if len(encoded) > options.DERLimits.MaxBytes {
			return nil, ErrChain
		}
		id := sha256.Sum256(encoded)
		if _, duplicate := seen[id]; duplicate {
			return nil, ErrChain
		}
		seen[id] = struct{}{}
		var certificate pathSignedCertificate
		var err error
		if mixed {
			certificate, err = parseMixedNode(encoded, options.DERLimits)
		} else if kemPath {
			certificate, err = parseIssuanceNode(encoded, options.DERLimits, role == pathEndEntity && i == len(pathDER))
		} else {
			certificate, err = parsePathSignedCertificate(encoded, options.DERLimits, allowSLH)
		}
		if err != nil {
			return nil, fmt.Errorf("chain certificate %d: %w", i, ErrChain)
		}
		view, err := readPathCertificate(certificate, options.DERLimits)
		if err != nil || !view.validAt(options.Time) ||
			len(view.constraints) != 0 && !view.isCA ||
			mixed && (view.isCA && !view.keyUsagePresent || !view.isCA && view.canSignCert) {
			return nil, fmt.Errorf("chain certificate %d: %w", i, ErrChain)
		}
		certificates = append(certificates, certificate)
		views = append(views, view)
	}
	if !pathDNEqual(views[0].subject, views[0].issuer) ||
		mixed && !views[0].issuerKeyMatches(views[0]) ||
		certificates[0].verifySignature(certificates[0]) != nil {
		return nil, ErrChain
	}
	if unscopedKEM {
		if len(views[len(views)-1].extendedUsage) != 0 || !commonKEMUsage(views) {
			return nil, ErrChain
		}
	}
	// An issuing CA is an intermediate on the resulting path. Renewal
	// also accepts an existing end entity, which must never consume depth.
	intermediateEnd := len(views) - 1
	if role == pathIssuer || role == pathRenewal && views[intermediateEnd].isCA {
		intermediateEnd++
	}
	nameWork := options.MaxNameWork
	for i := range certificates {
		if i < len(certificates)-1 {
			if !views[i].isCA ||
				views[i].pqcSubject && !views[i].keyUsagePresent ||
				views[i].keyUsagePresent && !views[i].canSignCert ||
				!allowSLH && !views[i].keyUsagePresent ||
				role == pathEndEntity && !unscopedKEM && !views[i].allowsPurpose(usageOID) {
				return nil, fmt.Errorf("unauthorized issuer %d: %w", i, ErrChain)
			}
			if views[i].maxPathLen >= 0 {
				below := 0
				for j := i + 1; j < intermediateEnd; j++ {
					if !pathDNEqual(views[j].subject, views[j].issuer) {
						below++
					}
				}
				if below > views[i].maxPathLen {
					return nil, ErrChain
				}
			}
		}
		if i == 0 {
			continue
		}
		if i == len(views)-1 || !pathDNEqual(views[i].subject, views[i].issuer) {
			for j := 0; j < i; j++ {
				if !views[j].permitsNames(views[i], &nameWork) {
					return nil, fmt.Errorf("name constraint %d: %w", i, ErrChain)
				}
			}
		}
		if !pathDNEqual(views[i].issuer, views[i-1].subject) ||
			!views[i].issuerKeyMatches(views[i-1]) ||
			certificates[i].verifySignature(certificates[i-1]) != nil {
			return nil, fmt.Errorf("invalid issuer link %d: %w", i, ErrChain)
		}
		if err := checkRevocation(i, certificates, views); err != nil {
			return nil, fmt.Errorf("revocation check %d: %w", i, ErrChain)
		}
	}
	terminal := views[len(views)-1]
	switch role {
	case pathEndEntity:
		if !terminal.allowsPurpose(usageOID) ||
			(!allowSLH || mixed) && (terminal.isCA || !terminal.canAuthenticate()) {
			return nil, ErrChain
		}
	case pathCRLSigner:
		if !terminal.keyUsagePresent || !terminal.canSignCRL {
			return nil, ErrChain
		}
	case pathIssuer:
		if !terminal.isCA ||
			terminal.pqcSubject && !terminal.keyUsagePresent ||
			terminal.keyUsagePresent && !terminal.canSignCert {
			return nil, ErrChain
		}
	case pathRevocation:
		// A public revocation target need not be a TLS signing credential.
		if !mixed || terminal.isCA || options.Purpose != x509.ExtKeyUsageAny {
			return nil, ErrChain
		}
	case pathRenewal:
		if options.Purpose != x509.ExtKeyUsageAny || mixed && (terminal.isCA || !terminal.canAuthenticate()) {
			return nil, ErrChain
		}
	default:
		return nil, ErrChain
	}
	if err := verifyPathPolicies(views, options); err != nil {
		return nil, err
	}
	return certificates, nil
}

// commonKEMUsage never grants application rights. With no leaf EKU,
// require at least one supported purpose to survive all CA restrictions.
func commonKEMUsage(views []pathCertificate) bool {
	for usage := x509.ExtKeyUsageServerAuth; usage <= x509.ExtKeyUsageMicrosoftKernelCodeSigning; usage++ {
		oid, ok := extendedUsageOID(usage)
		if !ok {
			continue
		}
		allowed := true
		for _, view := range views {
			if !view.allowsPurpose(oid) {
				allowed = false
				break
			}
		}
		if allowed {
			return true
		}
	}
	return false
}
