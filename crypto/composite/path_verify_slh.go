// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// ErrSLHPath means an SLH path cannot be accepted under its supplied trust
// anchor, options and proof. It does not disclose which check failed.
var ErrSLHPath = errors.New("invalid SLH-DSA certificate chain")

// ErrSLHMetadata means Go X.509 cannot project an internally verified SLH
// certificate with a non-nil, correctly bound public key for a Step-CA user.
var ErrSLHMetadata = errors.New("SLH-DSA certificate metadata unavailable")

// VerifiedPathCertificate retains a certificate whose signature and path
// were checked by VerifySLHChain*. Its DER and SPKI accessors return copies.
// StepCAMetadata is a separate projection, not a new trust decision.
type VerifiedPathCertificate struct {
	rawDER      []byte
	subjectSPKI []byte
	subjectOID  asn1.ObjectIdentifier
	subjectKey  crypto.PublicKey
}

// RawDER returns the original, verified certificate DER as a fresh copy.
func (certificate *VerifiedPathCertificate) RawDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.rawDER)
}

// SubjectPublicKeyInfoDER returns the signed subject SPKI as a fresh copy.
func (certificate *VerifiedPathCertificate) SubjectPublicKeyInfoDER() []byte {
	if certificate == nil {
		return nil
	}
	return bytes.Clone(certificate.subjectSPKI)
}

// SubjectAlgorithmOID returns the signed SPKI algorithm identifier.
func (certificate *VerifiedPathCertificate) SubjectAlgorithmOID() asn1.ObjectIdentifier {
	if certificate == nil {
		return nil
	}
	return append(asn1.ObjectIdentifier(nil), certificate.subjectOID...)
}

// StepCAMetadata reparses the verified DER for Step-CA's metadata consumers.
// It fails if the public key cannot be projected without losing its SPKI
// binding. The returned Go SignatureAlgorithm may be Unknown for SLH and
// must never be used to redecide the verified signature or trust path.
func (certificate *VerifiedPathCertificate) StepCAMetadata() (*x509.Certificate, error) {
	if certificate == nil || len(certificate.rawDER) == 0 ||
		len(certificate.subjectSPKI) == 0 || certificate.subjectKey == nil {
		return nil, ErrSLHMetadata
	}
	return projectSLHPathMetadata(certificate.rawDER,
		certificate.subjectSPKI, certificate.subjectKey)
}

func projectSLHPathMetadata(rawDER, subjectSPKI []byte,
	subjectKey crypto.PublicKey,
) (*x509.Certificate, error) {
	if len(rawDER) == 0 || len(subjectSPKI) == 0 || subjectKey == nil {
		return nil, ErrSLHMetadata
	}
	metadata, err := x509.ParseCertificate(bytes.Clone(rawDER))
	if err != nil || !bytes.Equal(metadata.RawSubjectPublicKeyInfo, subjectSPKI) {
		return nil, ErrSLHMetadata
	}
	if storedSLH, ok := subjectKey.(*slhdsa.PublicKey); ok {
		parsedSLH, err := slhdsa.ParseSPKI(subjectSPKI)
		if err != nil || !storedSLH.Equal(parsedSLH) {
			return nil, ErrSLHMetadata
		}
		metadata.PublicKey = parsedSLH
	} else {
		if metadata.PublicKey == nil {
			return nil, ErrSLHMetadata
		}
		if key, ok := subjectKey.(interface{ Equal(crypto.PublicKey) bool }); ok {
			if !key.Equal(metadata.PublicKey) {
				return nil, ErrSLHMetadata
			}
		} else {
			storedDER, storedErr := x509.MarshalPKIXPublicKey(subjectKey)
			parsedDER, parsedErr := x509.MarshalPKIXPublicKey(metadata.PublicKey)
			if storedErr != nil || parsedErr != nil || !bytes.Equal(storedDER, parsedDER) {
				return nil, ErrSLHMetadata
			}
		}
	}
	if metadata.PublicKey == nil {
		return nil, ErrSLHMetadata
	}
	return metadata, nil
}

// VerifySLHChainWithoutRevocation checks signatures, trust, validity, names,
// purpose and policies under the supplied anchor. It does not check CRLs or
// the Step-CA revocation database. At least one path object must use SLH.
func VerifySLHChainWithoutRevocation(anchorDER []byte, pathDER [][]byte,
	options ChainOptions,
) ([]*VerifiedPathCertificate, error) {
	route, err := ClassifyPathEvidence(anchorDER, pathDER, nil, options)
	if err != nil || route != PathRouteSLH {
		return nil, ErrSLHPath
	}
	path, err := verifyPathCore(anchorDER, pathDER, options, pathEndEntity, true,
		func(_ int, _ []pathSignedCertificate, _ []pathCertificate) error {
			return nil
		})
	if err != nil {
		return nil, ErrSLHPath
	}
	return verifiedSLHPath(path)
}

// VerifySLHChainForRenewalWithoutRevocation checks the complete locally
// supplied chain under an exact trusted anchor without selecting an
// application EKU. Purpose must be x509.ExtKeyUsageAny. It validates DER,
// signatures, issuer links, time, names and certificate policies, but grants
// no authentication right by itself. The caller must separately verify
// possession of the leaf key, current revocation state, provisioner rights
// and replay. At least one certificate must use SLH; DER limits and path
// budgets come from options. The returned certificates own their data.
func VerifySLHChainForRenewalWithoutRevocation(anchorDER []byte,
	pathDER [][]byte, options ChainOptions,
) ([]*VerifiedPathCertificate, error) {
	if options.Purpose != x509.ExtKeyUsageAny {
		return nil, ErrSLHPath
	}
	route, err := ClassifyPathEvidence(anchorDER, pathDER, nil, options)
	if err != nil || route != PathRouteSLH {
		return nil, ErrSLHPath
	}
	path, err := verifyPathCore(anchorDER, pathDER, options, pathRenewal, true,
		func(_ int, _ []pathSignedCertificate, _ []pathCertificate) error {
			return nil
		})
	if err != nil {
		return nil, ErrSLHPath
	}
	return verifiedSLHPath(path)
}

// VerifySLHIssuerChain checks a configured CA issuer against one explicitly
// trusted root. pathDER runs from the root's child to the issuer; an empty
// path is allowed only when the issuer itself is the root. Every path link,
// including an SLH or classical issuer signature, is verified. The terminal
// must have CA constraints and permission to sign certificates. It does not
// check revocation or fetch roots. Purpose is ignored because this is a CA
// issuer validation, not validation of an end entity for a specific EKU.
func VerifySLHIssuerChain(anchorDER []byte, pathDER [][]byte,
	options ChainOptions,
) ([]*VerifiedPathCertificate, error) {
	route, err := classifyCertificateChain(anchorDER, pathDER,
		options.DERLimits, options.MaxCertificates)
	if err != nil || route != PathRouteSLH {
		return nil, ErrSLHPath
	}
	path, err := verifyPathCore(anchorDER, pathDER, options, pathIssuer, true,
		func(_ int, _ []pathSignedCertificate, _ []pathCertificate) error {
			return nil
		})
	if err != nil {
		return nil, ErrSLHPath
	}
	return verifiedSLHPath(path)
}

// VerifySLHChainWithLeafCRL checks one complete direct CRL for the leaf.
// As in Step-CA's verify --verify-crl route, intermediate revocation is not
// checked here. Callers needing proof for each path link use
// VerifySLHChainWithRevocation instead.
func VerifySLHChainWithLeafCRL(anchorDER []byte, pathDER [][]byte,
	leafCRLDER []byte, options ChainOptions,
) ([]*VerifiedPathCertificate, error) {
	if len(pathDER) == 0 || len(leafCRLDER) == 0 || options.MaxCRLs < 1 {
		return nil, ErrSLHPath
	}
	proof := make([]RevocationSet, len(pathDER))
	proof[len(proof)-1].Proofs = []RevocationProof{
		DirectCRLProof{CompleteDER: leafCRLDER},
	}
	route, err := ClassifyPathEvidence(anchorDER, pathDER, proof, options)
	if err != nil || route != PathRouteSLH {
		return nil, ErrSLHPath
	}
	path, err := verifyPathCore(anchorDER, pathDER, options, pathEndEntity, true,
		func(i int, certificates []pathSignedCertificate, views []pathCertificate) error {
			if i != len(pathDER) {
				return nil
			}
			if !views[i].directCRLCompatible {
				return ErrChain
			}
			return checkDirectCRLForMode(leafCRLDER, views[i], views[i-1],
				certificates[i-1], options, true)
		})
	if err != nil {
		return nil, ErrSLHPath
	}
	return verifiedSLHPath(path)
}

// VerifySLHChainWithRevocation validates locally supplied complete, delta,
// indirect and reason-partitioned CRL evidence for every certificate in the
// path. It does not fetch CRLs. The caller owns evidence collection and
// supplies aggregate bounds through ChainOptions.
func VerifySLHChainWithRevocation(anchorDER []byte, pathDER [][]byte,
	revocation []RevocationSet, options ChainOptions,
) ([]*VerifiedPathCertificate, error) {
	if len(pathDER) == 0 || len(revocation) != len(pathDER) ||
		options.MaxCertificates < len(pathDER)+1 || options.MaxCRLs < len(pathDER) {
		return nil, ErrSLHPath
	}
	route, err := ClassifyPathEvidence(anchorDER, pathDER, revocation, options)
	if err != nil || route != PathRouteSLH {
		return nil, ErrSLHPath
	}
	budget := &revocationBudget{
		certificates: options.MaxCertificates,
		crls:         options.MaxCRLs,
		nameWork:     options.MaxNameWork,
		active:       make(map[[32]byte]bool),
	}
	path, err := verifyRevocationPathCore(anchorDER, pathDER, revocation,
		options, pathEndEntity, budget, true)
	if err != nil {
		return nil, ErrSLHPath
	}
	return verifiedSLHPath(path)
}

func verifiedSLHPath(path []pathSignedCertificate) ([]*VerifiedPathCertificate, error) {
	verified := make([]*VerifiedPathCertificate, 0, len(path))
	for _, certificate := range path {
		view, err := verifiedSLHPathCertificate(certificate)
		if err != nil {
			return nil, ErrSLHPath
		}
		verified = append(verified, view)
	}
	return verified, nil
}

func verifiedSLHPathCertificate(certificate pathSignedCertificate) (*VerifiedPathCertificate, error) {
	if certificate.composite != nil || certificate.subjectKey == nil {
		return nil, ErrSLHPath
	}
	metadata := certificate.classical
	if certificate.slh != nil {
		metadata = certificate.slh.metadata
	}
	if metadata == nil {
		return nil, ErrSLHPath
	}
	var subject struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(metadata.RawSubjectPublicKeyInfo, &subject); err != nil || len(rest) != 0 {
		return nil, ErrSLHPath
	}
	return &VerifiedPathCertificate{
		rawDER:      bytes.Clone(metadata.Raw),
		subjectSPKI: bytes.Clone(metadata.RawSubjectPublicKeyInfo),
		subjectOID:  append(asn1.ObjectIdentifier(nil), subject.Algorithm.Algorithm...),
		subjectKey:  certificate.subjectKey,
	}, nil
}
