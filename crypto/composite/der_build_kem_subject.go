// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// ErrKEMIssuance reports an invalid RFC 9935 leaf, issuer or DER encoding.
var ErrKEMIssuance = errors.New("invalid ML-KEM certificate issuance")

// CreateKEMSubjectCertificateFromIssuer signs a KEM leaf using the exact
// issuer key bound to the supplied certificate. The caller establishes PoP.
func CreateKEMSubjectCertificateFromIssuer(template *x509.Certificate,
	issuerDER []byte, subject *mlkem.PublicKey, signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	if signer == nil || template == nil || validateDER(issuerDER, limits) != nil {
		return nil, ErrKEMIssuance
	}
	parent, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	if key, ok := signer.Public().(*slhdsa.PublicKey); ok {
		bound, err := slhdsa.ParseSPKI(parent.RawSubjectPublicKeyInfo)
		if err != nil || key == nil || !key.Equal(bound) || template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
			parent.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrKEMIssuance
		}
		alg, err := slhAlgorithmDER(key.Profile())
		if err != nil {
			return nil, ErrKEMIssuance
		}
		return issueKEM(template, parent, subject, alg, limits, func(tbs []byte) ([]byte, error) {
			return signSLHTBS(tbs, alg, key, signer, limits)
		})
	}
	issuerSPKI, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(issuerSPKI, parent.RawSubjectPublicKeyInfo) {
		return nil, ErrKEMIssuance
	}
	signatureAlgorithm, signOptions, err := slhSubjectIssuerAlgorithm(signer.Public(), template.SignatureAlgorithm)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	alg, err := asn1.Marshal(signatureAlgorithm)
	if err != nil {
		return nil, ErrKEMIssuance
	}
	return issueKEM(template, parent, subject, alg, limits, func(tbs []byte) ([]byte, error) {
		message := tbs
		if hash := signOptions.HashFunc(); hash != 0 {
			if !hash.Available() {
				return nil, ErrKEMIssuance
			}
			h := hash.New()
			if _, err := h.Write(tbs); err != nil {
				return nil, err
			}
			message = h.Sum(nil)
		}
		signature, err := signer.Sign(rand.Reader, message, signOptions)
		if err != nil || limits.check(len(signature)) != nil {
			return nil, ErrKEMIssuance
		}
		return boundedSequence(limits, tbs, alg, bitString(signature))
	})
}

// CompositeCertificateSigner keeps both private keys behind one boundary.
type CompositeCertificateSigner interface {
	Profile() Profile
	Sign([]byte, []byte) ([]byte, error)
	IssuerPublicKey() (*PublicKey, error)
}
type certSigner struct{ CompositeCertificateSigner }

func (s certSigner) PublicKey() (*PublicKey, error) { return s.IssuerPublicKey() }

// IssuerPublicKey returns the complete public pair for certificate binding.
func (k *PrivateKey) IssuerPublicKey() (*PublicKey, error) { return k.PublicKey() }

// IssuerPublicKey returns the public pair from one KMS instance.
func (s *KMSSigner) IssuerPublicKey() (*PublicKey, error) { return s.PublicKey() }

// CreateCompositeKEMCertificate derives the signature scheme from the
// issuer SPKI independently of the KEM and of the issuer's own signature.
func CreateCompositeKEMCertificate(template *x509.Certificate, issuerDER []byte,
	subject *mlkem.PublicKey, signer CompositeCertificateSigner, limits DERLimits,
) ([]byte, error) {
	if signer == nil || template == nil || template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		validateDER(issuerDER, limits) != nil {
		return nil, ErrKEMIssuance
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrKEMIssuance
	}
	public, err := ParseSubjectPublicKeyInfo(issuer.RawSubjectPublicKeyInfo, limits)
	if err != nil || public.Profile() != signer.Profile() {
		return nil, ErrKEMIssuance
	}
	bound, err := signer.IssuerPublicKey()
	if err != nil || bound == nil || bound.Profile() != public.Profile() || !bytes.Equal(bound.Bytes(), public.Key().Bytes()) {
		return nil, ErrKEMIssuance
	}
	alg, err := algorithmDER(public.Profile())
	if err != nil {
		return nil, ErrKEMIssuance
	}
	return issueKEM(template, issuer, subject, alg, limits, func(tbs []byte) ([]byte, error) {
		return signTBS(tbs, certSigner{signer}, limits)
	})
}

func issueKEM(template, issuerMetadata *x509.Certificate, subject *mlkem.PublicKey,
	algorithmDER []byte, limits DERLimits, sign func([]byte) ([]byte, error),
) ([]byte, error) {
	tbs, spki, err := kemCertificateTBS(template, issuerMetadata, subject, algorithmDER, limits)
	if err != nil {
		return nil, err
	}
	encoded, err := sign(tbs)
	if err != nil {
		return nil, err
	}
	child, _, err := ParseKEMSubjectCertificate(encoded, limits)
	if err != nil || !bytes.Equal(child.RawSubjectPublicKeyInfo, spki) ||
		CheckKEMIssuer(child, issuerMetadata) != nil {
		return nil, ErrKEMIssuance
	}
	return encoded, nil
}

// kemCertificateTBS shares the exact validated encoding between immediate
// issuance and an unsigned plan committed to a durable operation first.
func kemCertificateTBS(template, issuerMetadata *x509.Certificate, subject *mlkem.PublicKey,
	algorithmDER []byte, limits DERLimits,
) ([]byte, []byte, error) {
	if template == nil || issuerMetadata == nil || template.IsCA || subject == nil || template.KeyUsage != x509.KeyUsageKeyEncipherment ||
		!issuerMetadata.IsCA || !issuerMetadata.BasicConstraintsValid ||
		issuerMetadata.KeyUsage != 0 && issuerMetadata.KeyUsage&x509.KeyUsageCertSign == 0 ||
		ValidateSLHCertificateNames(template, limits) != nil || limits.check(len(algorithmDER)) != nil {
		return nil, nil, ErrKEMIssuance
	}
	for _, ext := range template.ExtraExtensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}) {
			return nil, nil, ErrKEMIssuance
		}
	}
	spki, err := mlkem.MarshalSPKI(subject)
	if err != nil || validateDER(spki, limits) != nil {
		return nil, nil, ErrKEMIssuance
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	issuerName, err := marshalName(issuerMetadata.RawSubject,
		issuerMetadata.Subject, limits)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	validity, err := marshalValidity(template.NotBefore, template.NotAfter, limits)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	authorityKeyID := template.AuthorityKeyId
	if len(issuerMetadata.SubjectKeyId) != 0 {
		authorityKeyID = issuerMetadata.SubjectKeyId
	}
	if limits.check(len(template.SubjectKeyId)) != nil ||
		limits.check(len(authorityKeyID)) != nil {
		return nil, nil, ErrKEMIssuance
	}
	extensions, err := buildCertificateExtensions(template,
		bytes.Equal(subjectName, []byte{0x30, 0x00}),
		template.SubjectKeyId, authorityKeyID, limits)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	parts := [][]byte{
		{0xa0, 0x03, 0x02, 0x01, 0x02},
		serial,
		algorithmDER,
		issuerName,
		validity,
		subjectName,
		spki,
	}
	if len(extensions) != 0 {
		if derTLVSize(len(extensions)) > limits.MaxBytes {
			return nil, nil, ErrKEMIssuance
		}
		parts = append(parts, wrapDER(0xa3, extensions))
	}
	tbs, err := boundedSequence(limits, parts...)
	if err != nil {
		return nil, nil, ErrKEMIssuance
	}
	return tbs, spki, nil
}

// ParseKEMSubjectCertificate validates the DER, subject key and signature
// envelope for a pure or composite KEM. Parsing establishes neither trust nor PoP.
func ParseKEMSubjectCertificate(der []byte, limits DERLimits) (
	*x509.Certificate, *mlkem.PublicKey, error,
) {
	node, err := parseIssuanceNode(der, limits, true)
	key, ok := node.subjectKey.(*mlkem.PublicKey)
	if err != nil || !ok || key == nil {
		return nil, nil, ErrKEMIssuance
	}
	if node.slh != nil {
		return node.slh.metadata, key, nil
	}
	if node.classical == nil {
		return nil, nil, ErrKEMIssuance
	}
	return node.classical, key, nil
}

func validKEMKeyUsage(certificate *x509.Certificate) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			return certificate.KeyUsage == x509.KeyUsageKeyEncipherment
		}
	}
	return false
}
