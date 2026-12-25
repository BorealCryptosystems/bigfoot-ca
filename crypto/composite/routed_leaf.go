// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"slices"
)

// RoutedLeaf is an immutable, unsigned certificate plan for a native
// ECDSA, RSA, Ed25519 or ML-DSA issuer. No private key is retained.
// The plan does not authorize signing or establish trust in the issuer.
type RoutedLeaf struct {
	tbs, issuer, issuerSPKI, algorithm []byte
	opts                               crypto.SignerOpts
	upper                              int
	limits                             DERLimits
}

// PrepareRoutedLeaf freezes the rendered fields, the exact subject SPKI,
// the algorithm and a positive RFC 5280 serial before any private operation.
// The caller validates the CSR, the issuer path, the time and the mandate.
// The returned plan holds no references to mutable caller-owned inputs.
func PrepareRoutedLeaf(template *x509.Certificate, issuerDER, spki []byte, limits DERLimits) (*RoutedLeaf, error) {
	if template == nil || template.PublicKey == nil || interfaceIsNil(template.PublicKey) || template.IsCA || template.SerialNumber == nil || template.SerialNumber.Sign() <= 0 ||
		template.SerialNumber.BitLen() > 159 || limits.check(len(issuerDER)) != nil || limits.check(len(spki)) != nil ||
		len(template.ExtraExtensions) > limits.MaxElements || !template.NotAfter.After(template.NotBefore) {
		return nil, ErrDER
	}
	if err := checkRoutedNames(template, limits); err != nil {
		return nil, err
	}
	issuer, err := ParseMixedCertificate(issuerDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	subject, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrKey
	}
	rendered, err := x509.MarshalPKIXPublicKey(template.PublicKey)
	if err != nil || !bytes.Equal(rendered, spki) ||
		len(template.RawSubjectPublicKeyInfo) > 0 && !bytes.Equal(template.RawSubjectPublicKeyInfo, spki) {
		return nil, ErrKey
	}
	// Preserve the native software issuer's RSA scheme, including PSS,
	// when no explicit template algorithm overrides it. A parent using
	// another key family does not dictate the issuer's signature scheme.
	requested := template.SignatureAlgorithm
	if issuer.PublicKeyAlgorithm == x509.RSA && requested == x509.UnknownSignatureAlgorithm {
		switch issuer.SignatureAlgorithm {
		case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
			requested = issuer.SignatureAlgorithm
		}
	}
	id, opts, err := slhSubjectIssuerAlgorithm(issuer.PublicKey, requested)
	if err != nil {
		return nil, ErrProfile
	}
	algorithm, err := asn1.Marshal(id)
	if err != nil {
		return nil, ErrDER
	}
	tbs, err := mixedCertificateTBS(template, issuer.Raw, issuer.PublicKey, subject, algorithm, limits)
	if err != nil {
		return nil, err
	}
	upper, err := mixedEnvelopeBound(issuer.PublicKey, tbs, algorithm, limits)
	if err != nil {
		return nil, err
	}
	if err = checkRoutedFields(template, issuer, spki, tbs, algorithm, limits); err != nil {
		return nil, err
	}
	return &RoutedLeaf{
		tbs:        tbs,
		issuer:     issuer.Raw,
		issuerSPKI: issuer.RawSubjectPublicKeyInfo,
		algorithm:  algorithm,
		opts:       opts,
		upper:      upper,
		limits:     limits,
	}, nil
}

// The authority applies its policy to the structured subject and SANs.
// An override may preserve their encoding but cannot substitute other
// identities or add a name absent from the authorized representation.
func checkRoutedNames(template *x509.Certificate, limits DERLimits) error {
	if len(template.RawSubject) > 0 {
		subject, err := marshalName(nil, template.Subject, limits)
		if err != nil || !bytes.Equal(subject, template.RawSubject) {
			return ErrDER
		}
	}
	seenSAN := false
	for _, ext := range template.ExtraExtensions {
		if !ext.Id.Equal([]int{2, 5, 29, 17}) {
			continue
		}
		if seenSAN {
			return ErrDER
		}
		seenSAN = true
		names, err := marshalGeneralNames(template.DNSNames, template.EmailAddresses, template.IPAddresses, template.URIs, limits)
		if err != nil || !bytes.Equal(names, ext.Value) {
			return ErrDER
		}
	}
	return nil
}

// Parse the exact TBS with an empty signature field solely to obtain its
// effective X.509 fields. A raw extension must not overwrite the authorized
// usages, issuer binding or distribution points. No unsigned envelope leaves
// this function or enters a verifier or a persistent record.
func checkRoutedFields(template, issuer *x509.Certificate, spki, tbs, algorithm []byte, limits DERLimits) error {
	unsigned, err := boundedSequence(limits, tbs, algorithm, bitString(nil))
	if err != nil {
		return ErrDER
	}
	leaf, err := x509.ParseCertificate(unsigned)
	if err != nil || leaf.IsCA || len(leaf.UnhandledCriticalExtensions) != 0 ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) || !bytes.Equal(leaf.RawIssuer, issuer.RawSubject) ||
		!bytes.Equal(leaf.AuthorityKeyId, issuer.SubjectKeyId) || !bytes.Equal(leaf.SubjectKeyId, template.SubjectKeyId) ||
		leaf.SerialNumber.Cmp(template.SerialNumber) != 0 || leaf.KeyUsage != template.KeyUsage ||
		!slices.Equal(leaf.ExtKeyUsage, template.ExtKeyUsage) || len(leaf.UnknownExtKeyUsage) != 0 ||
		!slices.Equal(leaf.CRLDistributionPoints, template.CRLDistributionPoints) {
		return ErrDER
	}
	return nil
}

// TBSHash identifies the exact unsigned bytes committed by the caller.
func (p *RoutedLeaf) TBSHash() [sha256.Size]byte { return sha256.Sum256(p.tbs) }

// MaxDERSize returns the upper bound in bytes, including the signature.
func (p *RoutedLeaf) MaxDERSize() int { return p.upper }

// Sign makes one attempt with the exact issuer and verifies the signature.
// The caller owns exclusive authorization for the attempt and handles any
// unknown outcome. This primitive never retries the provider.
func (p *RoutedLeaf) Sign(signer crypto.Signer) ([]byte, error) {
	if p == nil || p.opts == nil || p.upper <= 0 || signerIsNil(signer) {
		return nil, ErrKey
	}
	key := signer.Public()
	if key == nil || interfaceIsNil(key) {
		return nil, ErrKey
	}
	public, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(public, p.issuerSPKI) {
		return nil, ErrKey
	}
	opts := p.opts
	if original, ok := opts.(*rsa.PSSOptions); ok {
		options := *original
		opts = &options
	}
	tbs := bytes.Clone(p.tbs)
	der, err := signSingleTBS(tbs, p.algorithm, signer, opts, p.upper, p.limits)
	if err != nil || !bytes.Equal(tbs, p.tbs) || len(der) > p.upper || CheckMixedIssuer(der, p.issuer, p.limits) != nil {
		return nil, ErrSignature
	}
	return der, nil
}
