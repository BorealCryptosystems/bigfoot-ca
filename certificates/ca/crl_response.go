// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"fmt"
	"mime"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// readCRLResponse owns and closes the body exactly once. It preserves transport
// diagnostics and the HTTP status without exposing a remote error body.
// Successful bytes still require cryptographic verification by the caller.
func readCRLResponse(response *http.Response) ([]byte, error) {
	if response == nil || response.Body == nil {
		return nil, errors.New("missing CRL response body")
	}
	data, readErr := readLimitedClientBody(response.Body, composite.MaxCompositeCRLDERBytes)
	closeErr := response.Body.Close()
	var statusErr error
	if response.StatusCode != http.StatusOK {
		statusErr = &errs.Error{
			Status: response.StatusCode,
			Err:    fmt.Errorf("CRL request returned HTTP %d", response.StatusCode),
		}
	}
	if err := errors.Join(statusErr, readErr, closeErr); err != nil {
		clear(data)
		return nil, err
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/pkix-crl" || len(response.Header.Values("Content-Type")) != 1 || len(data) == 0 {
		clear(data)
		return nil, errors.New("invalid CRL response")
	}
	return data, nil
}
