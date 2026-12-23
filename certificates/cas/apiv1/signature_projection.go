// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ParseSignatureRequest keeps proof checking inside the parser for the subject
// algorithm. The three parsers accept disjoint public key algorithms.
func ParseSignatureRequest(der []byte, limits composite.DERLimits) (X509Request, error) {
	if len(der) == 0 || len(der) > limits.MaxBytes || limits.MaxDepth <= 0 || limits.MaxElements <= 0 {
		return X509Request{}, ErrX509Variant
	}
	if HasCompositeRequestKey(der) {
		return ParseCompositeSubjectRequest(der, limits)
	}
	return ParseNativeOrSLHRequest(der, limits)
}

// SignatureProjection returns policy metadata and a typed, verified subject
// key. The request itself remains the source of the signed bytes.
func (r X509Request) SignatureProjection() (*x509.CertificateRequest, error) {
	switch r.variant.(type) {
	case classicRequest:
		return r.Classic()
	case compositeRequest:
		csr, err := r.Composite()
		if err != nil {
			return nil, err
		}
		m, err := csr.Metadata()
		if err != nil {
			return nil, err
		}
		m.PublicKey = csr.SubjectPublicKey()
		m.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
		return m, nil
	case slhRequest:
		csr, err := r.SLH()
		if err != nil {
			return nil, err
		}
		m, err := csr.Metadata()
		if err != nil {
			return nil, err
		}
		m.PublicKey = csr.PublicKey()
		m.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
		return m, nil
	default:
		return nil, ErrX509Variant
	}
}
