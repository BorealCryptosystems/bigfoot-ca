// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package x509util

import (
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"
)

// NewCertificateFromSLHRequest applies Step-CA's normal certificate template
// options to a verified RFC 9909 CSR. Its signed SPKI, not Go's unknown-key
// metadata, owns the subject key. The caller still must authorize issuance.
func NewCertificateFromSLHRequest(request *slhx509.Request,
	opts ...Option,
) (*Certificate, error) {
	if request == nil || request.PublicKey() == nil ||
		request.VerifySignature() != nil {
		return nil, errors.New("SLH certificate request is invalid")
	}
	csr, err := request.Metadata()
	if err != nil || csr == nil {
		return nil, errors.New("SLH certificate request metadata is invalid")
	}
	csr.PublicKey = request.PublicKey()
	csr.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	options, err := new(Options).apply(csr, opts)
	if err != nil {
		return nil, err
	}
	return newCertificateWithOptions(csr, options)
}
