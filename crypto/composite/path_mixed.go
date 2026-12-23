// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Keep encapsulation-only keys out of all signature-bearing subject paths.
func mixedSigningSPKI(subject crypto.PublicKey, limits DERLimits) ([]byte, error) {
	if subject == nil || interfaceIsNil(subject) {
		return nil, ErrKey
	}
	switch key := subject.(type) {
	case *PublicKey:
		return MarshalSubjectPublicKeyInfo(key, limits)
	case *slhdsa.PublicKey:
		return slhdsa.MarshalSPKI(key)
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
		if _, _, err := slhSubjectIssuerAlgorithm(subject, x509.UnknownSignatureAlgorithm); err != nil {
			return nil, ErrKey
		}
		switch typed := subject.(type) {
		case *ecdsa.PublicKey:
			if typed.X == nil || typed.Y == nil || !typed.Curve.IsOnCurve(typed.X, typed.Y) {
				return nil, ErrKey
			}
		case *rsa.PublicKey:
			if typed.N.Sign() <= 0 || typed.N.Bit(0) == 0 || typed.Size() > limits.MaxBytes ||
				typed.E < 3 || typed.E > 1<<31-1 || typed.E&1 == 0 {
				return nil, ErrKey
			}
		}
		return x509.MarshalPKIXPublicKey(subject)
	default:
		return nil, ErrKey
	}
}

// parseMixedNode uses the same independent SPKI and signature decoding as
// an issuer of a KEM certificate. No leaf is parsed as a KEM here.
func parseMixedNode(der []byte, limits DERLimits) (pathSignedCertificate, error) {
	node, err := parseIssuanceNode(der, limits, false)
	if err != nil {
		return pathSignedCertificate{}, ErrChain
	}
	metadata := node.classical
	if node.slh != nil {
		metadata = node.slh.metadata
	}
	if metadata == nil || metadata.Version != 3 {
		return pathSignedCertificate{}, ErrChain
	}
	spki, err := mixedSigningSPKI(node.subjectKey, limits)
	if err != nil || !bytes.Equal(spki, metadata.RawSubjectPublicKeyInfo) {
		return pathSignedCertificate{}, ErrChain
	}
	fields, err := splitSequence(metadata.RawTBSCertificate)
	if err != nil || len(fields) < 7 || !validCertificateSerial(fields[1]) ||
		validateName(fields[3].full) != nil || validateValidity(fields[4].full) != nil ||
		validateName(fields[5].full) != nil {
		return pathSignedCertificate{}, ErrChain
	}
	// The metadata projection cannot represent issuer or subject unique IDs.
	for _, field := range fields[7:] {
		if field.tag != 0xa3 {
			return pathSignedCertificate{}, ErrChain
		}
	}
	return node, nil
}

func mixedMetadata(node pathSignedCertificate) *x509.Certificate {
	c := node.classical
	if node.slh != nil {
		c = node.slh.metadata
	}
	// The path engine has finished using the native metadata at this point.
	c.PublicKey = node.subjectKey
	return c
}

// ParseMixedCertificate decodes one bounded v3 signing certificate, including
// homogeneous chains. PublicKey is derived from the original SPKI. Go's
// algorithm fields may remain Unknown for RFC 9909 or RFC 10073. The returned
// object owns its DER. Parsing alone grants no trust or authority.
func ParseMixedCertificate(der []byte, limits DERLimits) (*x509.Certificate, error) {
	if limits.check(len(der)) != nil {
		return nil, ErrDER
	}
	node, err := parseMixedNode(bytes.Clone(der), limits)
	if err != nil {
		return nil, err
	}
	return mixedMetadata(node), nil
}

// CertificateSignatureProfile returns the validated outer RFC 10073
// identifier independent of the SPKI. It does not verify the signature.
func CertificateSignatureProfile(der []byte, limits DERLimits) (Profile, error) {
	node, err := parseMixedNode(der, limits)
	if err != nil || node.issuerSignature == nil {
		return 0, ErrProfile
	}
	return node.issuerSignature.Profile(), nil
}

// ParseCompositeIssuer projects a CA carrying a composite subject key for
// issuer binding and CRL construction. Profile is zero for a non-composite
// outer signature. VerifyMixedIssuerChain must establish trust separately.
func ParseCompositeIssuer(der []byte, limits DERLimits) (*Certificate, error) {
	cert, err := ParseCompositeSubject(der, limits)
	if err != nil {
		return nil, err
	}
	view, err := readPathCertificate(cert, limits)
	if err != nil || !view.isCA || !view.canSignCert || !view.keyUsagePresent {
		return nil, ErrChain
	}
	return cert, nil
}

// ValidateMixedTrustAnchor validates a caller-selected root's self-signature,
// key identifiers, validity at now, CA constraints and certificate-signing
// permission. It cannot determine whether the root is trusted by the operator.
func ValidateMixedTrustAnchor(der []byte, now time.Time, limits DERLimits) error {
	root, err := parseMixedNode(der, limits)
	if err != nil || now.IsZero() {
		return ErrChain
	}
	view, err := readPathCertificate(root, limits)
	if err != nil || !view.isCA || !view.keyUsagePresent || !view.canSignCert ||
		!view.validAt(now) || !view.issuerKeyMatches(view) || !pathDNEqual(view.subject, view.issuer) ||
		root.verifySignature(root) != nil {
		return ErrChain
	}
	return nil
}

// ParseCompositeSubject returns the original DER, TBS and composite public
// key for a leaf or CA. Profile is zero for non-composite signatures. Use
// CheckMixedIssuer or a mixed path verifier for signature validation.
func ParseCompositeSubject(der []byte, limits DERLimits) (*Certificate, error) {
	if limits.check(len(der)) != nil {
		return nil, ErrDER
	}
	node, err := parseMixedNode(bytes.Clone(der), limits)
	if err != nil {
		return nil, err
	}
	key, ok := node.subjectKey.(*PublicKey)
	if !ok {
		return nil, ErrChain
	}
	if node.issuerSignature != nil {
		return ParseCertificate(der, limits)
	}
	m := mixedMetadata(node)
	return &Certificate{
		signedDER:        signedDER{rawDER: m.Raw, tbs: m.RawTBSCertificate, signature: m.Signature},
		subjectPublicKey: key,
		extensions:       node.extensions,
	}, nil
}

// CheckMixedIssuer checks the direct issuer identity, CA permission and
// signature over the original DER. It does not establish a trust anchor or
// check validity dates, revocation, name constraints or certificate policy.
func CheckMixedIssuer(leafDER, issuerDER []byte, limits DERLimits) error {
	child, err := parseMixedNode(leafDER, limits)
	if err != nil {
		return ErrChain
	}
	parent, err := parseMixedNode(issuerDER, limits)
	if err != nil {
		return ErrChain
	}
	a, err := readPathCertificate(child, limits)
	if err != nil {
		return ErrChain
	}
	b, err := readPathCertificate(parent, limits)
	if err != nil || !b.isCA || !b.keyUsagePresent || !b.canSignCert || !a.isCA && a.canSignCert ||
		!pathDNEqual(a.issuer, b.subject) || !a.issuerKeyMatches(b) {
		return ErrChain
	}
	return child.verifySignature(parent)
}

func mixedProjection(nodes []pathSignedCertificate, err error) ([]*x509.Certificate, error) {
	if err != nil {
		return nil, err
	}
	result := make([]*x509.Certificate, len(nodes))
	for i, node := range nodes {
		// Return independently owned metadata, including its public key.
		m := mixedMetadata(node)
		owned, err := x509.ParseCertificate(bytes.Clone(m.Raw))
		if err != nil {
			return nil, ErrChain
		}
		switch m.PublicKey.(type) {
		case *PublicKey, *slhdsa.PublicKey:
			owned.PublicKey = m.PublicKey
		}
		result[i] = owned
	}
	return result, nil
}

// VerifyMixedChainWithoutRevocation verifies an ordered signature path from
// the supplied anchor's child to the leaf, including validity, policy, EKU
// and names. The result includes the anchor. Revocation is not checked.
func VerifyMixedChainWithoutRevocation(anchor []byte, path [][]byte, options ChainOptions) ([]*x509.Certificate, error) {
	return verifyMixedPath(anchor, path, options, pathEndEntity, nil)
}

// VerifyMixedIssuerChain validates a configured signing CA, with the same
// order and bounds as VerifyMixedChainWithoutRevocation. A root may be used
// directly with an empty path. No revocation evidence is inferred.
func VerifyMixedIssuerChain(anchor []byte, path [][]byte, options ChainOptions) ([]*x509.Certificate, error) {
	return verifyMixedPath(anchor, path, options, pathIssuer, nil)
}

// VerifyMixedChainForRenewalWithoutRevocation accepts only ExtKeyUsageAny.
// The caller must prove possession, authorization and revocation status.
func VerifyMixedChainForRenewalWithoutRevocation(anchor []byte, path [][]byte, options ChainOptions) ([]*x509.Certificate, error) {
	return verifyMixedPath(anchor, path, options, pathRenewal, nil)
}

// VerifyMixedChainWithLeafCRL requires one direct current CRL for the leaf.
// The caller remains responsible for intermediate revocation.
func VerifyMixedChainWithLeafCRL(anchor []byte, path [][]byte, crl []byte, options ChainOptions) ([]*x509.Certificate, error) {
	if len(crl) == 0 || len(path) == 0 || options.MaxCRLs < 1 {
		return nil, ErrChain
	}
	return verifyMixedPath(anchor, path, options, pathEndEntity, [][]byte{crl})
}

// VerifyMixedChain requires one complete, direct CRL per path certificate,
// in the same order. Only the authenticated issuer SPKI selects the CRL type.
func VerifyMixedChain(anchor []byte, path, crls [][]byte, options ChainOptions) ([]*x509.Certificate, error) {
	if len(path) == 0 || len(path) != len(crls) || len(crls) > options.MaxCRLs {
		return nil, ErrChain
	}
	return verifyMixedPath(anchor, path, options, pathEndEntity, crls)
}

func verifyMixedPath(anchor []byte, path [][]byte, options ChainOptions, role pathTerminalRole, crls [][]byte) ([]*x509.Certificate, error) {
	return mixedProjection(verifyPathNodes(anchor, path, options, role, true, true,
		func(i int, certs []pathSignedCertificate, views []pathCertificate) error {
			if len(crls) == 0 || len(crls) == 1 && i != len(path) {
				return nil
			}
			index := i - 1
			if len(crls) == 1 {
				index = 0
			}
			if !views[i].directCRLCompatible {
				return ErrChain
			}
			issuer := certs[i-1]
			return checkDirectCRLForMode(crls[index], views[i], views[i-1], issuer, options, issuer.subjectProfile() == 0)
		}))
}

// VerifyMixedChainWithRevocation checks direct, indirect, partitioned or
// delta CRLs for all links with aggregate signer-path and CRL budgets.
func VerifyMixedChainWithRevocation(anchor []byte, path [][]byte, revocation []RevocationSet, options ChainOptions) ([]*x509.Certificate, error) {
	if len(path) == 0 || len(path) != len(revocation) || options.MaxCertificates <= len(path) || options.MaxCRLs < len(path) {
		return nil, ErrChain
	}
	budget := &revocationBudget{
		mixed:        true,
		certificates: options.MaxCertificates,
		crls:         options.MaxCRLs,
		nameWork:     options.MaxNameWork,
		active:       make(map[[32]byte]bool),
	}
	return mixedProjection(verifyRevocationPathCore(anchor, path, revocation, options, pathEndEntity, budget, true))
}
