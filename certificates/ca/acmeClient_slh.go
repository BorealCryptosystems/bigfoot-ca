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
	if maxBytes <= 0 || c.validateResourceURL(endpoint) != nil {
		return nil, errors.New("invalid SLH ACME certificate request")
	}
	response, err := c.postWithAcceptContext(context.Background(), nil, endpoint,
		"application/pem-certificate-chain", withKid(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.readACMEProblemResponse(response)
	}
	if !validACMECertificateResponse(response) {
		return nil, errors.New("invalid SLH ACME certificate response")
	}
	body, err := readLimitedClientBody(response.Body, min(maxBytes, maxClientResponseBytes))
	if err != nil {
		return nil, err
	}
	return decodeSLHACMEChain(body)
}

func decodeSLHACMEChain(body []byte) ([][]byte, error) {
	var chain [][]byte
	invalid := errors.New("invalid SLH ACME certificate chain framing")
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
