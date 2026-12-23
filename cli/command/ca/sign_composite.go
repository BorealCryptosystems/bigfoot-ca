// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Only classify the input for size accounting. Unknown public-key and
// signature algorithms still require a successful typed verification.
func compositeCSRPrefix(data []byte) bool {
	block, _ := pem.Decode(utils.StripBOMPrefix(data))
	if block == nil {
		return false
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	return err == nil && (request.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm ||
		request.SignatureAlgorithm == x509.UnknownSignatureAlgorithm)
}

func verifySigningCSR(csr *x509.CertificateRequest, data []byte, maxBytes int64) (*composite.CertificateRequest, error) {
	if csr == nil {
		return nil, errors.New("missing certificate request")
	}
	if csr.SignatureAlgorithm != x509.UnknownSignatureAlgorithm && csr.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		if err := csr.CheckSignature(); err != nil {
			return nil, fmt.Errorf("csr has invalid signature: %w", err)
		}
		return nil, nil
	}
	input := bytes.TrimSpace(utils.StripBOMPrefix(data))
	if int64(len(data)) > maxBytes || !bytes.HasPrefix(input, []byte("-----BEGIN CERTIFICATE REQUEST-----")) ||
		bytes.Count(input, []byte("-----BEGIN ")) != 1 {
		return nil, errors.New("invalid composite CSR framing or size")
	}
	block, rest := pem.Decode(input)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, csr.Raw) {
		return nil, errors.New("invalid composite CSR framing")
	}
	request, err := composite.ParseCertificateRequest(csr.Raw, utils.CompositeDERLimits(maxBytes))
	if err != nil || request.VerifySignature(request.SubjectPublicKey()) != nil {
		return nil, errors.New("invalid composite CSR or signature")
	}
	if _, err := request.Metadata(); err != nil {
		return nil, errors.New("unsupported signed CSR attributes")
	}
	csr.PublicKey = request.SubjectPublicKey()
	return request, nil
}
