// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// ErrSLHIssuance means a certificate could not be built and verified under
// its explicitly selected SLH-DSA issuer. No classical fallback is attempted.
var ErrSLHIssuance = errors.New("invalid SLH-DSA certificate issuance")

// CreateSLHCertificateFromIssuer builds the final TBSCertificate directly
// from an authorized template and a caller-supplied subject key. The issuer
// signer may be local or a provider that genuinely supports the same exact
// SLH profile through crypto.Signer and slhdsa.SigningOptions. The issuer's
// certificate DER must bind that signer key; a nil issuerDER creates a
// self-signed CA only when the subject key is that same SLH key. Trust and
// authorization of an existing issuer chain remain the authority's concern.
func CreateSLHCertificateFromIssuer(template *x509.Certificate,
	issuerDER []byte, subject crypto.PublicKey, signer crypto.Signer,
	limits DERLimits,
) ([]byte, error) {
	return createSLHCertificateFromIssuer(template, issuerDER, subject,
		signer, limits, false)
}

// CreateSLHSelfSignedLeaf issues a directly trusted self-signed SLH leaf.
// The subject key must equal signer.Public(). It is not a CA and cannot sign
// subordinate certificates. The caller owns all inputs; limits are DER bytes,
// nesting levels, and elements. Invalid inputs or signatures return
// ErrSLHIssuance. Trust in the resulting leaf is an external decision.
func CreateSLHSelfSignedLeaf(template *x509.Certificate,
	subject *slhdsa.PublicKey, signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	return createSLHCertificateFromIssuer(template, nil, subject,
		signer, limits, true)
}

func createSLHCertificateFromIssuer(template *x509.Certificate,
	issuerDER []byte, subject crypto.PublicKey, signer crypto.Signer,
	limits DERLimits, selfSignedLeaf bool,
) ([]byte, error) {
	if template == nil || signer == nil || subject == nil ||
		template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		template.IsCA && !template.BasicConstraintsValid || limits.check(0) != nil {
		return nil, ErrSLHIssuance
	}
	if err := ValidateSLHCertificateNames(template, limits); err != nil {
		return nil, err
	}
	issuerKey, ok := signer.Public().(*slhdsa.PublicKey)
	if !ok || issuerKey == nil {
		return nil, ErrSLHIssuance
	}
	spki, err := marshalSLHSubjectSPKI(subject)
	if err != nil || validateDER(spki, limits) != nil {
		return nil, ErrSLHIssuance
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	issuerName := subjectName
	var parentSKI []byte
	if issuerDER == nil {
		rootSubject, ok := subject.(*slhdsa.PublicKey)
		if !ok || !issuerKey.Equal(rootSubject) ||
			selfSignedLeaf && (template.IsCA ||
				template.KeyUsage&x509.KeyUsageDigitalSignature == 0) ||
			!selfSignedLeaf && (!template.IsCA ||
				template.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, ErrSLHIssuance
		}
	} else {
		issuer, err := parsePathSignedCertificate(issuerDER, limits, true)
		if err != nil {
			return nil, ErrSLHIssuance
		}
		boundKey, ok := issuer.subjectKey.(*slhdsa.PublicKey)
		if !ok || !issuerKey.Equal(boundKey) {
			return nil, ErrSLHIssuance
		}
		issuerView, err := readPathCertificate(issuer, limits)
		if err != nil || !issuerView.isCA || !issuerView.keyUsagePresent ||
			!issuerView.canSignCert {
			return nil, ErrSLHIssuance
		}
		issuerMetadata := issuer.classical
		if issuer.slh != nil {
			issuerMetadata = issuer.slh.metadata
		}
		if issuerMetadata == nil {
			return nil, ErrSLHIssuance
		}
		issuerName, err = marshalName(issuerMetadata.RawSubject,
			issuerMetadata.Subject, limits)
		if err != nil {
			return nil, ErrSLHIssuance
		}
		parentSKI = issuerMetadata.SubjectKeyId
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	algorithm, err := slhAlgorithmDER(issuerKey.Profile())
	if err != nil {
		return nil, ErrSLHIssuance
	}
	validity, err := marshalValidity(template.NotBefore, template.NotAfter, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	subjectKeyID := template.SubjectKeyId
	if len(subjectKeyID) == 0 && template.IsCA {
		var subjectInfo struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if rest, err := asn1.Unmarshal(spki, &subjectInfo); err != nil ||
			len(rest) != 0 ||
			subjectInfo.Key.BitLength != 8*len(subjectInfo.Key.Bytes) {
			return nil, ErrSLHIssuance
		}
		hash := sha256.Sum256(subjectInfo.Key.Bytes)
		subjectKeyID = hash[:20]
	}
	authorityKeyID := template.AuthorityKeyId
	if issuerDER != nil && len(parentSKI) != 0 {
		authorityKeyID = parentSKI
	}
	if limits.check(len(subjectKeyID)) != nil || limits.check(len(authorityKeyID)) != nil ||
		invalidSLHSubjectUsage(template, subject) {
		return nil, ErrSLHIssuance
	}
	extensions, err := buildCertificateExtensions(template,
		bytes.Equal(subjectName, []byte{0x30, 0x00}), subjectKeyID,
		authorityKeyID, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	parts := [][]byte{
		{0xa0, 0x03, 0x02, 0x01, 0x02},
		serial,
		algorithm,
		issuerName,
		validity,
		subjectName,
		spki,
	}
	if len(extensions) != 0 {
		if derTLVSize(len(extensions)) > limits.MaxBytes {
			return nil, ErrSLHIssuance
		}
		parts = append(parts, wrapDER(0xa3, extensions))
	}
	tbs, err := boundedSequence(limits, parts...)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	encoded, err := signSLHTBS(tbs, algorithm, issuerKey, signer, limits)
	if err != nil {
		return nil, err
	}
	parsed, err := parseSLHSignedCertificate(encoded, limits)
	if err != nil || parsed.verifySignature(issuerKey) != nil {
		return nil, ErrSLHIssuance
	}
	return encoded, nil
}

func marshalSLHSubjectSPKI(subject crypto.PublicKey) ([]byte, error) {
	if key, ok := subject.(*slhdsa.PublicKey); ok {
		return slhdsa.MarshalSPKI(key)
	}
	return x509.MarshalPKIXPublicKey(subject)
}

func invalidSLHSubjectUsage(template *x509.Certificate, subject crypto.PublicKey) bool {
	switch subject.(type) {
	case *slhdsa.PublicKey, *mldsa.PublicKey:
		const allowed = x509.KeyUsageDigitalSignature |
			x509.KeyUsageContentCommitment | x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign
		if template.KeyUsage&^allowed != 0 ||
			template.IsCA && template.KeyUsage&x509.KeyUsageCertSign == 0 ||
			!template.IsCA && template.KeyUsage&x509.KeyUsageCertSign != 0 {
			return true
		}
	}
	return false
}

func slhAlgorithmDER(profile slhdsa.Profile) ([]byte, error) {
	oid, err := profile.OID()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
}

func signSLHTBS(tbs, algorithm []byte, issuerKey *slhdsa.PublicKey,
	signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	if validateDER(tbs, limits) != nil || issuerKey == nil || signer == nil {
		return nil, ErrSLHIssuance
	}
	profile := issuerKey.Profile()
	signatureSize := profile.SignatureSize()
	bitStringSize := derTLVSize(1 + signatureSize)
	if signatureSize == 0 || bitStringSize > limits.MaxBytes ||
		len(algorithm) > limits.MaxBytes-bitStringSize ||
		len(tbs) > limits.MaxBytes-bitStringSize-len(algorithm) ||
		derTLVSize(len(tbs)+len(algorithm)+bitStringSize) > limits.MaxBytes {
		return nil, ErrSLHIssuance
	}
	signature, err := signer.Sign(rand.Reader, tbs,
		slhdsa.SigningOptions{Profile: profile})
	if err != nil || len(signature) != signatureSize ||
		slhdsa.Verify(issuerKey, profile, tbs, signature) != nil {
		return nil, ErrSLHIssuance
	}
	signatureDER := wrapDER(0x03, append([]byte{0}, signature...))
	encoded, err := boundedSequence(limits, tbs, algorithm, signatureDER)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	return encoded, nil
}
