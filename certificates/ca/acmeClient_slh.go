// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// GetSLHCertificateChain performs an authenticated ACME POST-as-GET.
// It returns the exact, untrusted DER in leaf-first order. The caller must
// authenticate the chain and check the subject key and identifiers before use.
// maxBytes bounds the PEM response in addition to the client-wide ceiling.
func (c *ACMEClient) GetSLHCertificateChain(endpoint string, maxBytes int64) ([][]byte, error) {
	return c.GetSignedCertificateChain(endpoint, maxBytes)
}

// GetSignedCertificateChain fetches the untrusted, leaf-first DER via
// authenticated POST-as-GET for a signed CSR. The caller must verify the
// exact key, identifiers and trust path before storing the result. maxBytes
// bounds the entire encoded PEM response within the client-wide ceiling.
func (c *ACMEClient) GetSignedCertificateChain(endpoint string, maxBytes int64) ([][]byte, error) {
	return c.GetSignedCertificateChainContext(context.Background(), endpoint, maxBytes)
}

// GetSignedCertificateChainContext is the cancelable form of GetSignedCertificateChain.
// The returned DER has the same ordering, size and trust requirements.
func (c *ACMEClient) GetSignedCertificateChainContext(ctx context.Context, endpoint string, maxBytes int64) ([][]byte, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil || maxBytes <= 0 || c.validateResourceURL(endpoint) != nil {
		return nil, errors.New("invalid ACME certificate request")
	}
	response, err := c.postWithAcceptContext(ctx, nil, endpoint,
		"application/pem-certificate-chain", withKid(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.readACMEProblemResponse(response)
	}
	if !validACMECertificateResponse(response) {
		return nil, errors.New("invalid ACME certificate response")
	}
	body, err := readLimitedClientBody(response.Body, min(maxBytes, maxClientResponseBytes))
	if err != nil {
		return nil, err
	}
	return decodeSLHACMEChain(body)
}

func decodeSLHACMEChain(body []byte) ([][]byte, error) {
	var chain [][]byte
	invalid := errors.New("invalid ACME certificate chain framing")
	for rest := bytes.TrimSpace(body); len(rest) > 0; {
		if len(chain) >= composite.MaxTransportCertificates || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalid
		}
		block, tail := pem.Decode(rest)
		// pem.Decode otherwise skips malformed blocks preceding a valid one.
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(block.Bytes) == 0 ||
			bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return nil, invalid
		}
		chain = append(chain, block.Bytes)
		rest = bytes.TrimSpace(tail)
	}
	if len(chain) == 0 {
		return nil, invalid
	}
	return chain, nil
}
