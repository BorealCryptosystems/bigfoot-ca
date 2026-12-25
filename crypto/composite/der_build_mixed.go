// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateMixedCertificate signs an authorized v3 certificate with the complete
// RFC 10073 pair bound to issuerDER. Subject may be a signing key from any
// supported family. Limits bound each DER object; no ownership is transferred.
// The caller establishes issuer trust, time, subject possession and policy.
func CreateMixedCertificate(template *x509.Certificate, issuerDER []byte, subject crypto.PublicKey,
	signer CompositeCertificateSigner, limits DERLimits,
) ([]byte, error) {
	return createMixedCertificate(template, issuerDER, subject, signer, limits, nil)
}

// CreateMixedCertificateWithPreSign invokes beforeSign once after preparing the
// TBS, with the complete DER byte upper bound. An error stops before signing.
func CreateMixedCertificateWithPreSign(template *x509.Certificate, issuerDER []byte, subject crypto.PublicKey,
	signer CompositeCertificateSigner, limits DERLimits, beforeSign func(int) error,
) ([]byte, error) {
	if beforeSign == nil {
		return nil, ErrDER
	}
	return createMixedCertificate(template, issuerDER, subject, signer, limits, beforeSign)
}

func createMixedCertificate(template *x509.Certificate, issuerDER []byte, subject crypto.PublicKey,
	signer CompositeCertificateSigner, limits DERLimits, beforeSign func(int) error,
) ([]byte, error) {
	if template == nil || signer == nil || interfaceIsNil(signer) || template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return nil, ErrDER
	}
	public, err := signer.IssuerPublicKey()
	if err != nil || public == nil || public.Profile() != signer.Profile() {
		return nil, ErrKey
	}
	algorithm, err := algorithmDER(public.Profile())
	if err != nil {
		return nil, err
	}
	tbs, err := mixedCertificateTBS(template, issuerDER, public, subject, algorithm, limits)
	if err != nil {
		return nil, err
	}
	der, err := signTBSWithPreSign(tbs, certSigner{signer}, limits, beforeSign)
	if err != nil {
		return nil, err
	}
	if CheckMixedIssuer(der, issuerDER, limits) != nil {
		return nil, ErrSignature
	}
	return der, nil
}

// CreateCompositeSubjectCertificate certifies an RFC 10073 subject with
// a conventional, ML-DSA or SLH-DSA signer bound to issuerDER. The caller
// authorizes the template and verifies trust and proof of possession.
func CreateCompositeSubjectCertificate(template *x509.Certificate, issuerDER []byte, subject *PublicKey,
	signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	return createCompositeSubjectCertificate(template, issuerDER, subject, signer, limits, nil)
}

// CreateCompositeSubjectCertificateWithPreSign has the same reservation
// semantics as CreateMixedCertificateWithPreSign, for a non-composite CA.
func CreateCompositeSubjectCertificateWithPreSign(template *x509.Certificate, issuerDER []byte, subject *PublicKey,
	signer crypto.Signer, limits DERLimits, beforeSign func(int) error,
) ([]byte, error) {
	if beforeSign == nil {
		return nil, ErrDER
	}
	return createCompositeSubjectCertificate(template, issuerDER, subject, signer, limits, beforeSign)
}

func createCompositeSubjectCertificate(template *x509.Certificate, issuerDER []byte, subject *PublicKey,
	signer crypto.Signer, limits DERLimits, beforeSign func(int) error,
) ([]byte, error) {
	if template == nil || signerIsNil(signer) || subject == nil {
		return nil, ErrDER
	}
	issuer := signer.Public()
	if issuer == nil || interfaceIsNil(issuer) {
		return nil, ErrKey
	}
	var algorithm []byte
	var opts crypto.SignerOpts
	var err error
	slh, usesSLH := issuer.(*slhdsa.PublicKey)
	if usesSLH {
		if template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			return nil, ErrProfile
		}
		algorithm, err = slhAlgorithmDER(slh.Profile())
	} else {
		id, options, algorithmErr := slhSubjectIssuerAlgorithm(issuer, template.SignatureAlgorithm)
		if algorithmErr != nil {
			return nil, ErrProfile
		}
		opts = options
		algorithm, err = asn1.Marshal(id)
	}
	if err != nil {
		return nil, ErrDER
	}
	tbs, err := mixedCertificateTBS(template, issuerDER, issuer, subject, algorithm, limits)
	if err != nil {
		return nil, err
	}
	upper, err := mixedEnvelopeBound(issuer, tbs, algorithm, limits)
	if err != nil {
		return nil, err
	}
	if beforeSign != nil {
		if err := beforeSign(upper); err != nil {
			return nil, err
		}
	}
	var der []byte
	if usesSLH {
		der, err = signSLHTBS(tbs, algorithm, slh, signer, limits)
	} else {
		der, err = signSingleTBS(tbs, algorithm, signer, opts, upper, limits)
	}
	if err != nil || len(der) > upper || CheckMixedIssuer(der, issuerDER, limits) != nil {
		return nil, ErrSignature
	}
	return der, nil
}

func signSingleTBS(tbs, algorithm []byte, signer crypto.Signer, opts crypto.SignerOpts, upper int, limits DERLimits) ([]byte, error) {
	message := tbs
	if hash := opts.HashFunc(); hash != 0 {
		if !hash.Available() {
			return nil, ErrProfile
		}
		h := hash.New()
		if _, err := h.Write(tbs); err != nil {
			return nil, ErrSignature
		}
		message = h.Sum(nil)
	}
	signature, signErr := signer.Sign(rand.Reader, message, opts)
	if signErr != nil || len(signature) == 0 || len(signature) > upper {
		return nil, ErrSignature
	}
	return boundedSequence(limits, tbs, algorithm, bitString(signature))
}

func mixedCertificateTBS(template *x509.Certificate, issuerDER []byte, public, subject crypto.PublicKey,
	algorithm []byte, limits DERLimits,
) ([]byte, error) {
	if limits.check(len(issuerDER)) != nil || len(template.ExtraExtensions) > limits.MaxElements ||
		ValidateSLHCertificateNames(template, limits) != nil {
		return nil, ErrDER
	}
	parent, err := parseMixedNode(issuerDER, limits)
	if err != nil {
		return nil, ErrChain
	}
	view, err := readPathCertificate(parent, limits)
	if err != nil || !view.isCA || !view.keyUsagePresent || !view.canSignCert {
		return nil, ErrChain
	}
	expected, err := mixedSigningSPKI(public, limits)
	if err != nil || !bytes.Equal(expected, mixedMetadata(parent).RawSubjectPublicKeyInfo) {
		return nil, ErrKey
	}
	spki, err := mixedSigningSPKI(subject, limits)
	if err != nil || sharedSigningComponent(public, subject) {
		return nil, ErrKey
	}
	serial, err := certificateSerial(template.SerialNumber, limits)
	if err != nil {
		return nil, err
	}
	tpl := *template
	if tpl.IsCA && len(tpl.SubjectKeyId) == 0 {
		parts, e := splitSequence(spki)
		if e != nil || len(parts) != 2 {
			return nil, ErrDER
		}
		key, e := parseAlignedBits(parts[1])
		if e != nil {
			return nil, ErrDER
		}
		hash := sha256.Sum256(key)
		tpl.SubjectKeyId = hash[:20]
	}
	if len(view.subjectKeyID) > 0 {
		tpl.AuthorityKeyId = view.subjectKeyID
	}
	tbs, err := marshalUnsignedTemplate(&tpl, view.subject, spki, algorithm, serial, limits)
	if err != nil {
		return nil, err
	}
	// Validate the effective signed extensions, including template overrides,
	// before a reservation or either private signing operation can occur.
	fields, err := splitSequence(tbs)
	if err != nil || len(fields) < 7 {
		return nil, ErrDER
	}
	extensions, err := parseCertificateExtensions(fields[7:])
	if err != nil {
		return nil, ErrDER
	}
	child, err := readPathCertificate(pathSignedCertificate{
		classical:  &x509.Certificate{RawTBSCertificate: tbs},
		subjectKey: subject,
		extensions: extensions,
	}, limits)
	if err != nil || child.isCA != tpl.IsCA || !child.issuerKeyMatches(view) ||
		child.isCA && !child.canSignCert || !child.isCA && (!child.canAuthenticate() || child.canSignCert) {
		return nil, ErrDER
	}
	return tbs, nil
}

// A CA component cannot also be certified as a stand-alone key or reused
// under a second composite profile. Both inputs have passed SPKI validation.
func sharedSigningComponent(issuer, subject crypto.PublicKey) bool {
	pair, ok := issuer.(*PublicKey)
	other := subject
	if !ok {
		pair, ok = subject.(*PublicKey)
		if !ok {
			return false
		}
		other = issuer
	}
	switch key := other.(type) {
	case *PublicKey:
		a, err := pair.profile.spec()
		if err != nil {
			return true
		}
		b, err := key.profile.spec()
		if err != nil {
			return true
		}
		return bytes.Equal(pair.encoded[:a.publicSize], key.encoded[:b.publicSize]) ||
			bytes.Equal(pair.encoded[a.publicSize:], key.encoded[b.publicSize:])
	case *mldsa.PublicKey:
		return bytes.Equal(pair.pq.Bytes(), key.Bytes())
	case *rsa.PublicKey:
		component, ok := pair.traditional.(*rsa.PublicKey)
		return ok && component.N.Cmp(key.N) == 0
	case *ecdsa.PublicKey:
		return key.Equal(pair.traditional)
	case ed25519.PublicKey:
		return key.Equal(pair.traditional)
	default:
		return false
	}
}

func mixedEnvelopeBound(issuer crypto.PublicKey, tbs, algorithm []byte, limits DERLimits) (int, error) {
	size := 0
	switch key := issuer.(type) {
	case *PublicKey:
		spec, err := key.Profile().spec()
		if err != nil {
			return 0, err
		}
		size = spec.sigSize + spec.maxTraditionalSignature()
	case *slhdsa.PublicKey:
		size = key.Profile().SignatureSize()
	case *rsa.PublicKey:
		size = key.Size()
	case *ecdsa.PublicKey:
		// Each positive DER INTEGER may require one leading sign octet.
		size = derTLVSize(2 * derTLVSize((key.Curve.Params().BitSize+7)/8+1))
	case ed25519.PublicKey:
		size = ed25519.SignatureSize
	case *mldsa.PublicKey:
		switch key.Parameters() {
		case mldsa.MLDSA44():
			size = mldsa.MLDSA44SignatureSize
		case mldsa.MLDSA65():
			size = mldsa.MLDSA65SignatureSize
		case mldsa.MLDSA87():
			size = mldsa.MLDSA87SignatureSize
		}
	}
	count := 1
	signature := derTLVSize(1 + size)
	if size <= 0 || signature > limits.MaxBytes || len(algorithm) > limits.MaxBytes-signature ||
		len(tbs) > limits.MaxBytes-signature-len(algorithm) ||
		validateElements(tbs, 2, limits, &count, true) != nil ||
		validateElements(algorithm, 2, limits, &count, true) != nil ||
		validateElements([]byte{3, 2, 0, 0}, 2, limits, &count, true) != nil {
		return 0, ErrDER
	}
	upper := derTLVSize(len(tbs) + len(algorithm) + signature)
	if limits.check(upper) != nil {
		return 0, ErrDER
	}
	return upper, nil
}
