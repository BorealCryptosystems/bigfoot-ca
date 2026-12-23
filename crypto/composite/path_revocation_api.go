package composite

import (
	"crypto/sha256"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// RevocationProof is one signed CRL scope. Direct and indirect CRLs have
// separate representations so that a signer path cannot be silently omitted.
// Their values or non-nil pointers can be placed in a RevocationSet.
type RevocationProof interface {
	revocationProof()
}

// DirectCRLProof describes a complete CRL from the certificate issuer and
// an optional delta CRL for the same scope.
type DirectCRLProof struct {
	CompleteDER []byte
	DeltaDER    []byte
}

func (DirectCRLProof) revocationProof() {}

// CRLSignerPath describes a local, ordered certification path from the same
// caller-trusted anchor to an indirect CRL signer. Revocation[i] covers
// Certificates[i]; an empty path names the anchor itself as signer.
type CRLSignerPath struct {
	Certificates [][]byte
	Revocation   []RevocationSet
}

// IndirectCRLProof describes a CRL whose signer differs from the certificate
// issuer, with an optional delta of the same scope and an explicit signer path.
type IndirectCRLProof struct {
	CompleteDER []byte
	DeltaDER    []byte
	Signer      CRLSignerPath
}

func (IndirectCRLProof) revocationProof() {}

// RevocationSet holds the locally supplied CRL scopes for one certificate.
// Their validated reason coverage must include every RFC 5280 reason.
type RevocationSet struct {
	Proofs []RevocationProof
}

type revocationBudget struct {
	mixed        bool
	certificates int
	crls         int
	nameWork     int
	active       map[[32]byte]bool
}

// VerifyChainWithRevocation checks an ordered composite certificate path and
// all locally supplied CRL scopes. Proofs may be complete, delta, indirect or
// reason-partitioned. No CRL is fetched; incomplete evidence fails closed.
// MaxCertificates and MaxCRLs bound aggregate objects, including signer paths.
func VerifyChainWithRevocation(anchorDER []byte, pathDER [][]byte,
	revocation []RevocationSet, options ChainOptions,
) ([]*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if len(revocation) != len(pathDER) || len(pathDER) == 0 ||
		options.MaxCertificates < len(pathDER)+1 || options.MaxCRLs < len(pathDER) {
		return nil, ErrChain
	}
	budget := &revocationBudget{
		certificates: options.MaxCertificates,
		crls:         options.MaxCRLs,
		nameWork:     options.MaxNameWork,
		active:       make(map[[32]byte]bool),
	}
	return verifyRevocationPath(anchorDER, pathDER, revocation, options, pathEndEntity, budget)
}

func verifyRevocationPath(anchorDER []byte, pathDER [][]byte,
	revocation []RevocationSet, options ChainOptions, role pathTerminalRole,
	budget *revocationBudget,
) ([]*Certificate, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	path, err := verifyRevocationPathCore(anchorDER, pathDER, revocation,
		options, role, budget, false)
	if err != nil {
		return nil, err
	}
	certificates := make([]*Certificate, len(path))
	for i, certificate := range path {
		certificates[i] = certificate.composite
	}
	return certificates, nil
}

func verifyRevocationPathCore(anchorDER []byte, pathDER [][]byte,
	revocation []RevocationSet, options ChainOptions, role pathTerminalRole,
	budget *revocationBudget, allowSLH bool,
) ([]pathSignedCertificate, error) {
	if len(revocation) != len(pathDER) || len(pathDER)+1 > budget.certificates {
		return nil, ErrChain
	}
	budget.certificates -= len(pathDER) + 1
	pathOptions := options
	if role == pathCRLSigner {
		pathOptions.PolicyOIDs = nil
		pathOptions.RequireExplicitPolicy = false
		pathOptions.InhibitPolicyMapping = false
		pathOptions.InhibitAnyPolicy = false
	}
	return verifyPathNodes(anchorDER, pathDER, pathOptions, role, allowSLH, budget.mixed, func(
		i int, certificates []pathSignedCertificate, views []pathCertificate,
	) error {
		return checkRevocationSetCore(anchorDER, certificates[i], revocation[i-1],
			certificates[i-1], views[i-1], views[i], pathOptions, budget, allowSLH)
	})
}

func checkRevocationSetCore(anchorDER []byte, childCertificate pathSignedCertificate,
	evidence RevocationSet, issuerCertificate pathSignedCertificate,
	issuer, child pathCertificate, options ChainOptions,
	budget *revocationBudget, allowSLH bool,
) error {
	if len(evidence.Proofs) == 0 || len(evidence.Proofs) > budget.crls {
		return ErrChain
	}
	key := sha256.Sum256(childCertificate.TBS())
	if budget.active[key] {
		return ErrChain
	}
	budget.active[key] = true
	defer delete(budget.active, key)

	var covered pathReasonMask
	for _, proof := range evidence.Proofs {
		var complete, delta []byte
		var signer *CRLSignerPath
		indirect := false
		switch typed := proof.(type) {
		case DirectCRLProof:
			complete, delta = typed.CompleteDER, typed.DeltaDER
		case *DirectCRLProof:
			if typed == nil {
				return ErrChain
			}
			complete, delta = typed.CompleteDER, typed.DeltaDER
		case IndirectCRLProof:
			complete, delta, indirect = typed.CompleteDER, typed.DeltaDER, true
			signer = &typed.Signer
		case *IndirectCRLProof:
			if typed == nil {
				return ErrChain
			}
			complete, delta, indirect = typed.CompleteDER, typed.DeltaDER, true
			signer = &typed.Signer
		default:
			return ErrChain
		}
		count := 1
		if len(delta) != 0 {
			count++
		}
		if len(complete) == 0 || count > budget.crls {
			return ErrChain
		}
		budget.crls -= count
		keyCertificate := issuerCertificate
		keyView := issuer
		if indirect {
			if signer == nil || len(signer.Certificates) != len(signer.Revocation) {
				return ErrChain
			}
			chain, err := verifyRevocationPathCore(anchorDER, signer.Certificates,
				signer.Revocation, options, pathCRLSigner, budget, allowSLH)
			if err != nil {
				return ErrChain
			}
			keyCertificate = chain[len(chain)-1]
			keyView, err = readPathCertificate(keyCertificate, options.DERLimits)
			if err != nil {
				return ErrChain
			}
		}
		// The authenticated CRL signer key selects the parser independently
		// of the signature on its own certificate and of the leaf profile.
		parseNative := allowSLH
		if budget.mixed {
			parseNative = keyCertificate.subjectProfile() == 0
		}
		base, err := readPathCRLForMode(complete, options, parseNative)
		if err != nil || base.deltaBase != nil {
			return ErrChain
		}
		if !pathCRLSignerMatchesForMode(base, keyCertificate, keyView, indirect, parseNative) {
			return ErrChain
		}
		var update *pathCRLView
		if len(delta) != 0 {
			candidate, err := readPathCRLForMode(delta, options, parseNative)
			if err != nil || !pathCRLDeltaMatches(base, candidate) ||
				!pathCRLSignerMatchesForMode(candidate, keyCertificate, keyView, indirect, parseNative) {
				return ErrChain
			}
			update = &candidate
		}
		reasons, err := pathCRLCoverage(base, child, issuer, indirect,
			options.DERLimits, &budget.nameWork)
		if err != nil {
			return err
		}
		entryIssuer := child.issuer
		if !indirect {
			entryIssuer = base.issuer
		}
		if base.ambiguousEntryIssuer(entryIssuer, child.serial) ||
			update != nil && update.ambiguousEntryIssuer(entryIssuer, child.serial) {
			return ErrChain
		}
		if update != nil {
			if entry, found := update.hasEntry(entryIssuer, child.serial); found {
				if entry.reason != 8 {
					return ErrChain
				}
				if reasons&(1<<6) == 0 {
					return ErrChain
				}
				if previous, listed := base.hasEntry(entryIssuer, child.serial); listed &&
					previous.reason != 6 {
					return ErrChain
				}
				covered |= reasons
				continue
			}
		}
		if _, found := base.hasEntry(entryIssuer, child.serial); found {
			return ErrChain
		}
		covered |= reasons
	}
	if covered != pathAllReasons {
		return ErrChain
	}
	return nil
}
