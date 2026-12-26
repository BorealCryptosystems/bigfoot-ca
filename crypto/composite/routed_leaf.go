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
	"fmt"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type routedSubjectKind uint8

const (
	routedSigningSubject routedSubjectKind = iota + 1
	routedKEMSubject
)

// RoutedLeaf is an immutable, unsigned certificate plan for a supported
// single or composite signing key. No private key is retained.
// The plan does not authorize signing or establish trust in the issuer.
type RoutedLeaf struct {
	tbs, issuer, issuerSPKI, algorithm []byte
	opts                               crypto.SignerOpts
	upper                              int
	limits                             DERLimits
	subjectKind                        routedSubjectKind
}

// PrepareRoutedLeaf freezes the rendered fields, the exact subject SPKI,
// the algorithm and a positive RFC 5280 serial before any private operation.
// The caller validates the CSR, the issuer path, the time and the mandate.
// The returned plan holds no references to mutable caller-owned inputs.
func PrepareRoutedLeaf(template *x509.Certificate, issuerDER, spki []byte, limits DERLimits) (*RoutedLeaf, error) {
	if template != nil {
		if _, kem := template.PublicKey.(*mlkem.PublicKey); kem {
			return nil, ErrKey
		}
	}
	return prepareRoutedLeaf(template, issuerDER, spki, limits, "")
}

// PrepareRoutedKEMLeaf freezes a KEM leaf without invoking a private key.
// Only the caller's authenticated, single-use possession mandate may authorize
// signing. A KEM key is never interpreted as a signed-CSR or CA signing key.
func PrepareRoutedKEMLeaf(template *x509.Certificate, issuerDER, spki []byte, limits DERLimits) (*RoutedLeaf, error) {
	if template == nil {
		return nil, ErrKey
	}
	if subject, ok := template.PublicKey.(*mlkem.PublicKey); !ok || subject == nil {
		return nil, ErrKey
	}
	return prepareRoutedLeaf(template, issuerDER, spki, limits, "")
}

func prepareRoutedLeaf(template *x509.Certificate, issuerDER, spki []byte, limits DERLimits, permanent string) (*RoutedLeaf, error) {
	if template == nil || template.PublicKey == nil || interfaceIsNil(template.PublicKey) || template.IsCA || template.SerialNumber == nil || template.SerialNumber.Sign() <= 0 ||
		template.SerialNumber.BitLen() > 159 || limits.check(len(issuerDER)) != nil || limits.check(len(spki)) != nil ||
		len(template.ExtraExtensions) > limits.MaxElements || !template.NotAfter.After(template.NotBefore) {
		return nil, ErrDER
	}
	if err := checkRoutedNames(template, limits, permanent); err != nil {
		return nil, fmt.Errorf("routed certificate identities: %w", err)
	}
	issuer, err := ParseMixedCertificate(issuerDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	subject := template.PublicKey
	kind := routedSigningSubject
	var rendered []byte
	if kem, ok := subject.(*mlkem.PublicKey); ok {
		kind = routedKEMSubject
		rendered, err = mlkem.MarshalSPKI(kem)
	} else {
		rendered, err = mixedSigningSPKI(subject, limits)
	}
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
	var algorithm []byte
	var opts crypto.SignerOpts
	switch key := issuer.PublicKey.(type) {
	case *PublicKey:
		if requested != x509.UnknownSignatureAlgorithm {
			return nil, ErrProfile
		}
		algorithm, err = algorithmDER(key.Profile())
	case *slhdsa.PublicKey:
		if requested != x509.UnknownSignatureAlgorithm {
			return nil, ErrProfile
		}
		algorithm, err = slhAlgorithmDER(key.Profile())
	default:
		id, options, e := slhSubjectIssuerAlgorithm(key, requested)
		if e != nil {
			return nil, ErrProfile
		}
		opts = options
		algorithm, err = asn1.Marshal(id)
	}
	if err != nil {
		return nil, err
	}
	var tbs []byte
	if kem, ok := subject.(*mlkem.PublicKey); ok {
		tbs, _, err = kemCertificateTBS(template, issuer, kem, algorithm, limits)
	} else {
		tbs, err = mixedCertificateTBS(template, issuer.Raw, issuer.PublicKey, subject, algorithm, limits)
	}
	if err != nil {
		return nil, fmt.Errorf("routed certificate encoding: %w", err)
	}
	upper, err := mixedEnvelopeBound(issuer.PublicKey, tbs, algorithm, limits)
	if err != nil {
		return nil, err
	}
	if err = checkRoutedFields(template, issuer, spki, tbs, algorithm, limits, permanent); err != nil {
		return nil, fmt.Errorf("routed certificate fields: %w", err)
	}
	return &RoutedLeaf{
		tbs:         tbs,
		issuer:      issuer.Raw,
		issuerSPKI:  issuer.RawSubjectPublicKeyInfo,
		algorithm:   algorithm,
		opts:        opts,
		upper:       upper,
		limits:      limits,
		subjectKind: kind,
	}, nil
}

// The authority applies its policy to the structured subject and SANs.
// An override may preserve their encoding but cannot substitute other
// identities or add a name absent from the authorized representation.
func checkRoutedNames(template *x509.Certificate, limits DERLimits, permanent string) error {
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
		if permanent != "" {
			names, err = routedPermanentSAN(permanent, limits)
		}
		if err != nil || !bytes.Equal(names, ext.Value) {
			return ErrDER
		}
	}
	if permanent != "" && !seenSAN {
		return ErrDER
	}
	return nil
}

// Parse the exact TBS with an empty signature field solely to obtain its
// effective X.509 fields. A raw extension must not overwrite the authorized
// usages, issuer binding or distribution points. No unsigned envelope leaves
// this function or enters a verifier or a persistent record.
func checkRoutedFields(template, issuer *x509.Certificate, spki, tbs, algorithm []byte, limits DERLimits, permanent string) error {
	unsigned, err := boundedSequence(limits, tbs, algorithm, bitString(nil))
	if err != nil {
		return ErrDER
	}
	leaf, err := x509.ParseCertificate(unsigned)
	if err != nil {
		return ErrDER
	}
	for _, oid := range leaf.UnhandledCriticalExtensions {
		// The exact permanentIdentifier SAN was checked above. Go does not
		// project this otherName into its structured certificate fields.
		if permanent == "" || !oid.Equal([]int{2, 5, 29, 17}) {
			return ErrDER
		}
	}
	if leaf.IsCA ||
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
	if p == nil || p.upper <= 0 || signerIsNil(signer) {
		return nil, ErrKey
	}
	key := signer.Public()
	if key == nil || interfaceIsNil(key) {
		return nil, ErrKey
	}
	public, err := mixedSigningSPKI(key, p.limits)
	if err != nil || !bytes.Equal(public, p.issuerSPKI) {
		return nil, ErrKey
	}
	opts := p.opts
	if original, ok := opts.(*rsa.PSSOptions); ok {
		options := *original
		opts = &options
	}
	tbs := bytes.Clone(p.tbs)
	var der []byte
	if slh, ok := key.(*slhdsa.PublicKey); ok {
		der, err = signSLHTBS(tbs, p.algorithm, slh, signer, p.limits)
	} else if opts != nil {
		der, err = signSingleTBS(tbs, p.algorithm, signer, opts, p.upper, p.limits)
	} else {
		return nil, ErrKey
	}
	return p.checked(tbs, der, err)
}

// SignComposite commits both components of the exact issuer in one
// signing operation. It never attempts an individual component on error.
func (p *RoutedLeaf) SignComposite(signer CompositeCertificateSigner) ([]byte, error) {
	if p == nil || p.upper <= 0 || signer == nil || interfaceIsNil(signer) {
		return nil, ErrKey
	}
	key, err := signer.IssuerPublicKey()
	if err != nil || key == nil || key.Profile() != signer.Profile() {
		return nil, ErrKey
	}
	public, err := MarshalSubjectPublicKeyInfo(key, p.limits)
	if err != nil || !bytes.Equal(public, p.issuerSPKI) {
		return nil, ErrKey
	}
	tbs := bytes.Clone(p.tbs)
	der, err := signTBS(tbs, certSigner{signer}, p.limits)
	return p.checked(tbs, der, err)
}

func (p *RoutedLeaf) checked(tbs, der []byte, err error) ([]byte, error) {
	if err != nil || !bytes.Equal(tbs, p.tbs) || len(der) > p.upper || p.checkIssuer(der) != nil {
		return nil, ErrSignature
	}
	return der, nil
}

func (p *RoutedLeaf) checkIssuer(der []byte) error {
	switch p.subjectKind {
	case routedSigningSubject:
		return CheckMixedIssuer(der, p.issuer, p.limits)
	case routedKEMSubject:
		leaf, _, err := ParseKEMSubjectCertificate(der, p.limits)
		if err != nil {
			return err
		}
		issuer, err := ParseMixedCertificate(p.issuer, p.limits)
		if err != nil {
			return err
		}
		return CheckKEMIssuer(leaf, issuer)
	default:
		return ErrKey
	}
}
