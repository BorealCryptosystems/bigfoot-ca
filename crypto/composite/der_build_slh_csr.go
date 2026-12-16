// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateSLHCertificateRequest signs one PKCS#10 request with the exact
// RFC 9909 key profile. The signer may be local or an actually capable KMS.
// DERLimits bound the complete request, its nesting and element count before
// signing; no auxiliary key or temporary signed object is created.
func CreateSLHCertificateRequest(template *x509.CertificateRequest,
	signer crypto.Signer, limits DERLimits,
) ([]byte, error) {
	if template == nil || signer == nil ||
		template.SignatureAlgorithm != x509.UnknownSignatureAlgorithm ||
		limits.check(0) != nil {
		return nil, ErrSLHRequest
	}
	public, ok := signer.Public().(*slhdsa.PublicKey)
	if !ok || public == nil {
		return nil, ErrSLHRequest
	}
	spki, err := slhdsa.MarshalSPKI(public)
	if err != nil || validateDER(spki, limits) != nil {
		return nil, ErrSLHRequest
	}
	subject, err := marshalName(template.RawSubject, template.Subject, limits)
	if err != nil {
		return nil, ErrSLHRequest
	}
	attributes, err := marshalTemplateAttributes(template, limits)
	if err != nil {
		return nil, ErrSLHRequest
	}
	info, err := boundedSequence(limits,
		[]byte{0x02, 0x01, 0x00}, subject, spki, attributes)
	if err != nil {
		return nil, ErrSLHRequest
	}
	algorithm, err := slhAlgorithmDER(public.Profile())
	if err != nil {
		return nil, ErrSLHRequest
	}
	signatureSize := public.Profile().SignatureSize()
	bitStringSize := derTLVSize(1 + signatureSize)
	if signatureSize == 0 || bitStringSize > limits.MaxBytes ||
		len(algorithm) > limits.MaxBytes-bitStringSize ||
		len(info) > limits.MaxBytes-bitStringSize-len(algorithm) ||
		derTLVSize(len(info)+len(algorithm)+bitStringSize) > limits.MaxBytes {
		return nil, ErrSLHRequest
	}
	signature, err := signer.Sign(rand.Reader, info,
		slhdsa.SigningOptions{Profile: public.Profile()})
	if err != nil || len(signature) != signatureSize ||
		slhdsa.Verify(public, public.Profile(), info, signature) != nil {
		return nil, ErrSLHRequest
	}
	signatureDER := wrapDER(0x03, append([]byte{0}, signature...))
	requestDER, err := boundedSequence(limits, info, algorithm, signatureDER)
	if err != nil {
		return nil, ErrSLHRequest
	}
	if _, err := ParseSLHCertificateRequest(requestDER, limits); err != nil {
		return nil, ErrSLHRequest
	}
	return requestDER, nil
}
