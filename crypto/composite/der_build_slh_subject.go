// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateSLHSubjectCertificateFromIssuer issues a certificate for an RFC 9909
// subject key using an RSA, ECDSA, Ed25519, or available ML-DSA CA. The issuer
// certificate must bind signer.Public(), be a CA, and have permitted signing
// usage. The template selects subject, validity, serial, extensions, and an
// optional signature algorithm compatible with the issuer key. The caller
// owns template and issuerDER; this function
// neither changes nor retains them. limits bounds each DER object in bytes,
// nesting levels, and parsed elements. Errors are ErrSLHIssuance for invalid
// input, unsupported issuer, failed signing or verification, and exceeded
// limits. The caller remains responsible for issuer trust and authorization.
// A composite issuer is outside the homogeneous composite chain contract.
func CreateSLHSubjectCertificateFromIssuer(template *x509.Certificate,
	issuerDER []byte, subject *slhdsa.PublicKey, signer crypto.Signer,
	limits DERLimits,
) ([]byte, error) {
	if template == nil || len(issuerDER) == 0 || subject == nil || signer == nil ||
		template.IsCA && !template.BasicConstraintsValid || limits.check(0) != nil {
		return nil, ErrSLHIssuance
	}
	if err := ValidateSLHCertificateNames(template, limits); err != nil {
		return nil, err
	}
	if _, ok := signer.Public().(*slhdsa.PublicKey); ok {
		return nil, ErrSLHIssuance
	}
	issuer, err := parsePathSignedCertificate(issuerDER, limits, true)
	if err != nil || issuer.composite != nil {
		return nil, ErrSLHIssuance
	}
	issuerMetadata := issuer.classical
	if issuer.slh != nil {
		issuerMetadata = issuer.slh.metadata
	}
	if issuerMetadata == nil {
		return nil, ErrSLHIssuance
	}
	issuerSPKI, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(issuerSPKI,
		issuerMetadata.RawSubjectPublicKeyInfo) {
		return nil, ErrSLHIssuance
	}
	issuerView, err := readPathCertificate(issuer, limits)
	if err != nil || !issuerView.isCA ||
		issuerView.keyUsagePresent && !issuerView.canSignCert ||
		issuerView.pqcSubject && !issuerView.keyUsagePresent {
		return nil, ErrSLHIssuance
	}
	signatureAlgorithm, signOptions, err := slhSubjectIssuerAlgorithm(
		signer.Public(), template.SignatureAlgorithm)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	algorithmDER, err := asn1.Marshal(signatureAlgorithm)
	if err != nil || limits.check(len(algorithmDER)) != nil {
		return nil, ErrSLHIssuance
	}
	spki, err := slhdsa.MarshalSPKI(subject)
	if err != nil || validateDER(spki, limits) != nil {
		return nil, ErrSLHIssuance
	}
	subjectName, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	issuerName, err := marshalName(issuerMetadata.RawSubject,
		issuerMetadata.Subject, limits)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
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
			len(rest) != 0 || subjectInfo.Key.BitLength != 8*len(subjectInfo.Key.Bytes) {
			return nil, ErrSLHIssuance
		}
		hash := sha256.Sum256(subjectInfo.Key.Bytes)
		subjectKeyID = hash[:20]
	}
	authorityKeyID := template.AuthorityKeyId
	if len(issuerMetadata.SubjectKeyId) != 0 {
		authorityKeyID = issuerMetadata.SubjectKeyId
	}
	if invalidSLHSubjectUsage(template, subject) ||
		limits.check(len(subjectKeyID)) != nil || limits.check(len(authorityKeyID)) != nil {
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
		algorithmDER,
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
	message := tbs
	if hash := signOptions.HashFunc(); hash != 0 {
		if !hash.Available() {
			return nil, ErrSLHIssuance
		}
		hasher := hash.New()
		if _, err := hasher.Write(tbs); err != nil {
			return nil, ErrSLHIssuance
		}
		message = hasher.Sum(nil)
	}
	signature, err := signer.Sign(rand.Reader, message, signOptions)
	if err != nil || limits.check(len(signature)) != nil {
		return nil, ErrSLHIssuance
	}
	signatureDER := wrapDER(0x03, append([]byte{0}, signature...))
	encoded, err := boundedSequence(limits, tbs, algorithmDER, signatureDER)
	if err != nil {
		return nil, ErrSLHIssuance
	}
	child, err := parsePathSignedCertificate(encoded, limits, true)
	if err != nil || child.verifySignature(issuer) != nil {
		return nil, ErrSLHIssuance
	}
	return encoded, nil
}

func slhSubjectIssuerAlgorithm(public crypto.PublicKey,
	requested x509.SignatureAlgorithm,
) (pkix.AlgorithmIdentifier,
	crypto.SignerOpts, error,
) {
	switch key := public.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		if requested == x509.UnknownSignatureAlgorithm {
			requested = x509.SHA256WithRSA
		}
		var suffix int
		var hash crypto.Hash
		pss := false
		switch requested {
		case x509.SHA256WithRSA:
			suffix, hash = 11, crypto.SHA256
		case x509.SHA384WithRSA:
			suffix, hash = 12, crypto.SHA384
		case x509.SHA512WithRSA:
			suffix, hash = 13, crypto.SHA512
		case x509.SHA256WithRSAPSS:
			pss, hash = true, crypto.SHA256
		case x509.SHA384WithRSAPSS:
			pss, hash = true, crypto.SHA384
		case x509.SHA512WithRSAPSS:
			pss, hash = true, crypto.SHA512
		default:
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		if pss {
			parameters, err := slhRSAPSSParameters(hash)
			if err != nil {
				return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
			}
			return pkix.AlgorithmIdentifier{
				Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
				Parameters: parameters,
			}, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}, nil
		}
		return pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, suffix},
			Parameters: asn1.NullRawValue,
		}, hash, nil
	case *ecdsa.PublicKey:
		if key == nil {
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		var defaultAlgorithm x509.SignatureAlgorithm
		switch key.Curve {
		case elliptic.P224(), elliptic.P256():
			defaultAlgorithm = x509.ECDSAWithSHA256
		case elliptic.P384():
			defaultAlgorithm = x509.ECDSAWithSHA384
		case elliptic.P521():
			defaultAlgorithm = x509.ECDSAWithSHA512
		default:
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		if requested == x509.UnknownSignatureAlgorithm {
			requested = defaultAlgorithm
		}
		var oid asn1.ObjectIdentifier
		var hash crypto.Hash
		switch requested {
		case x509.ECDSAWithSHA256:
			oid, hash = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, crypto.SHA256
		case x509.ECDSAWithSHA384:
			oid, hash = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, crypto.SHA384
		case x509.ECDSAWithSHA512:
			oid, hash = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, crypto.SHA512
		default:
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		return pkix.AlgorithmIdentifier{Algorithm: oid}, hash, nil
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize ||
			requested != x509.UnknownSignatureAlgorithm && requested != x509.PureEd25519 {
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		return pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112},
		}, crypto.Hash(0), nil
	case *mldsa.PublicKey:
		if !mldsa.Supported || key == nil ||
			!slhMLDSARequestedAlgorithm(key.Parameters(), requested) {
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		var oid asn1.ObjectIdentifier
		switch key.Parameters() {
		case mldsa.MLDSA44():
			oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
		case mldsa.MLDSA65():
			oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
		case mldsa.MLDSA87():
			oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
		default:
			return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
		}
		return pkix.AlgorithmIdentifier{Algorithm: oid}, crypto.Hash(0), nil
	default:
		return pkix.AlgorithmIdentifier{}, nil, ErrSLHIssuance
	}
}
